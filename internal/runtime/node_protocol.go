package runtime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"net"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/jashok5/shadowsocks-go/internal/model"
)

type NodeProtocolConfig struct {
	NodeID            int
	Sort              int
	ListenAddress     string
	ListenPort        int
	ListenPorts       []int
	TLSMode           string
	TLSCertFile       string
	TLSKeyFile        string
	TLSACMEDomain     string
	RealityPrivateKey string
	RealityServerName string
	RealityServer     string
	RealityPort       int
	RealityShortID    string
	Transport         string
	TransportPath     string
	ServiceName       string
	Flow              string
	PacketEncoding    string
	ObfsType          string
	ObfsPassword      string
	NodeSpeedLimit    float64
	Users             []ProtocolUser
	LegacyInput       *SyncInput
	Limiters          *ProtocolLimiters
	Sessions          *ProtocolSessionRegistry
	PolicyFingerprint string
	Policy            *ProtocolPolicy
	Traffic           map[int]ProtocolTraffic
}

type ProtocolUser struct {
	ID             int
	Credential     string
	SpeedLimit     float64
	MaxConnections int
	Enabled        bool
	TrafficUsed    int64
	TrafficLimit   int64
	DisconnectIP   []string
}

type NodeProtocolSnapshot struct {
	UserTransfer  map[int]model.PortTransfer
	UserOnlineIP  map[int][]string
	Sort          int
	ListenAddress string
	ListenPort    int
	Users         int
	Running       bool
	LastError     string
}

type NodeProtocolDriver interface {
	Sort() int
	Validate(NodeProtocolConfig) error
	Start(context.Context, NodeProtocolConfig) error
	Apply(context.Context, NodeProtocolConfig) error
	Stop(context.Context) error
	Snapshot(context.Context) (NodeProtocolSnapshot, error)
}

type NodeProtocolListenerReplacement interface {
	RequiresListenerReplacement(previous, next NodeProtocolConfig) bool
}

type NodeProtocolFactory func() NodeProtocolDriver

type NodeProtocolRegistry struct {
	mu        sync.RWMutex
	factories map[int]NodeProtocolFactory
	concrete  map[int]bool
}

type NodeProtocolManager struct {
	mu            sync.Mutex
	trafficMu     sync.Mutex
	policyMu      sync.RWMutex
	onlineMu      sync.Mutex
	registry      *NodeProtocolRegistry
	driver        NodeProtocolDriver
	config        NodeProtocolConfig
	limiters      *ProtocolLimiters
	sessions      *ProtocolSessionRegistry
	ipConnections *UserIPConnectionRegistry
	traffic       map[int]ProtocolTraffic
	onlineSeen    map[int]map[string]time.Time
	onlineTTL     time.Duration
	now           func() time.Time
}

type NodeProtocolRouter struct {
	mu        sync.Mutex
	registry  *NodeProtocolRegistry
	instances map[int]*NodeProtocolManager
	ports     map[int]int
}

func NewNodeProtocolRegistry() *NodeProtocolRegistry {
	return &NodeProtocolRegistry{factories: make(map[int]NodeProtocolFactory), concrete: make(map[int]bool)}
}

func (r *NodeProtocolRegistry) Register(sort int, factory NodeProtocolFactory) error {
	if sort < 0 {
		return fmt.Errorf("invalid node protocol sort=%d", sort)
	}
	if factory == nil {
		return fmt.Errorf("node protocol factory is nil for sort=%d", sort)
	}
	driver := factory()
	if driver == nil {
		return fmt.Errorf("node protocol factory returned nil for sort=%d", sort)
	}
	if driver.Sort() != sort {
		return fmt.Errorf("node protocol factory sort mismatch: registered=%d driver=%d", sort, driver.Sort())
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.factories[sort]; exists {
		return fmt.Errorf("node protocol sort=%d is already registered", sort)
	}
	r.factories[sort] = factory
	r.concrete[sort] = false
	return nil
}

func (r *NodeProtocolRegistry) RegisterConcrete(sort int, factory NodeProtocolFactory) error {
	if err := r.Register(sort, factory); err != nil {
		return err
	}
	r.mu.Lock()
	r.concrete[sort] = true
	r.mu.Unlock()
	return nil
}

func (r *NodeProtocolRegistry) requiresConcreteValidation(sort int) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.concrete[sort]
}

func (r *NodeProtocolRegistry) New(sort int) (NodeProtocolDriver, error) {
	r.mu.RLock()
	factory, exists := r.factories[sort]
	r.mu.RUnlock()
	if !exists {
		return nil, fmt.Errorf("unsupported node protocol sort=%d", sort)
	}
	driver := factory()
	if driver == nil || driver.Sort() != sort {
		return nil, fmt.Errorf("node protocol factory became invalid for sort=%d", sort)
	}
	return driver, nil
}

func (r *NodeProtocolRegistry) validateFactory(sort int) error {
	_, err := r.New(sort)
	if err != nil {
		return err
	}
	return nil
}

func (r *NodeProtocolRegistry) Registered(sort int) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	_, exists := r.factories[sort]
	return exists
}

func NewNodeProtocolManager(registry *NodeProtocolRegistry) (*NodeProtocolManager, error) {
	if registry == nil {
		return nil, fmt.Errorf("node protocol registry is nil")
	}
	return &NodeProtocolManager{
		registry:   registry,
		onlineSeen: make(map[int]map[string]time.Time),
		onlineTTL:  2 * time.Minute,
		now:        time.Now,
	}, nil
}

func NewNodeProtocolRouter(registry *NodeProtocolRegistry) (*NodeProtocolRouter, error) {
	if registry == nil {
		return nil, fmt.Errorf("node protocol registry is nil")
	}
	return &NodeProtocolRouter{registry: registry, instances: make(map[int]*NodeProtocolManager), ports: make(map[int]int)}, nil
}

func (r *NodeProtocolRouter) Apply(ctx context.Context, config NodeProtocolConfig) error {
	if config.NodeID <= 0 {
		return fmt.Errorf("node protocol node ID must be positive")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	manager := r.instances[config.NodeID]
	var previousPorts []int
	if manager != nil {
		previousPorts = protocolListenPorts(manager.config)
	}
	for _, port := range protocolListenPorts(config) {
		if owner, exists := r.ports[port]; exists && owner != config.NodeID {
			return fmt.Errorf("node protocol listen port=%d is already assigned to node_id=%d", port, owner)
		}
	}
	if manager == nil {
		var err error
		manager, err = NewNodeProtocolManager(r.registry)
		if err != nil {
			return err
		}
	}
	if err := manager.Apply(ctx, config); err != nil {
		return err
	}
	for _, port := range previousPorts {
		if !slices.Contains(protocolListenPorts(config), port) {
			delete(r.ports, port)
		}
	}
	for _, port := range protocolListenPorts(config) {
		r.ports[port] = config.NodeID
	}
	r.instances[config.NodeID] = manager
	return nil
}

func protocolListenPorts(config NodeProtocolConfig) []int {
	if len(config.ListenPorts) == 0 {
		if config.ListenPort > 0 {
			return []int{config.ListenPort}
		}
		return nil
	}
	return append([]int(nil), config.ListenPorts...)
}

func (r *NodeProtocolRouter) Remove(ctx context.Context, nodeID int) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	manager := r.instances[nodeID]
	if manager == nil {
		return nil
	}
	if err := manager.Stop(ctx); err != nil {
		return err
	}
	for _, port := range protocolListenPorts(manager.config) {
		delete(r.ports, port)
	}
	delete(r.instances, nodeID)
	return nil
}

func (r *NodeProtocolRouter) RemoveOtherNodes(ctx context.Context, keepNodeID int) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for nodeID, manager := range r.instances {
		if nodeID == keepNodeID {
			continue
		}
		if err := manager.Stop(ctx); err != nil {
			return fmt.Errorf("stop stale node protocol node_id=%d: %w", nodeID, err)
		}
		for _, port := range protocolListenPorts(manager.config) {
			delete(r.ports, port)
		}
		delete(r.instances, nodeID)
	}
	return nil
}

func (r *NodeProtocolRouter) Snapshot(ctx context.Context, nodeID int) (NodeProtocolSnapshot, error) {
	r.mu.Lock()
	manager := r.instances[nodeID]
	r.mu.Unlock()
	if manager == nil {
		return NodeProtocolSnapshot{}, nil
	}
	return manager.Snapshot(ctx)
}

func (r *NodeProtocolRouter) SnapshotAll(ctx context.Context) (map[int]NodeProtocolSnapshot, error) {
	r.mu.Lock()
	instances := make(map[int]*NodeProtocolManager, len(r.instances))
	maps.Copy(instances, r.instances)
	r.mu.Unlock()
	snapshots := make(map[int]NodeProtocolSnapshot, len(instances))
	for nodeID, manager := range instances {
		snapshot, err := manager.Snapshot(ctx)
		if err != nil {
			return nil, fmt.Errorf("snapshot node protocol node_id=%d: %w", nodeID, err)
		}
		snapshots[nodeID] = snapshot
	}
	return snapshots, nil
}

func (r *NodeProtocolRouter) Stop(ctx context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for nodeID, manager := range r.instances {
		if err := manager.Stop(ctx); err != nil {
			return fmt.Errorf("stop node protocol node_id=%d: %w", nodeID, err)
		}
		for _, port := range protocolListenPorts(manager.config) {
			delete(r.ports, port)
		}
		delete(r.instances, nodeID)
	}
	return nil
}

func (m *NodeProtocolManager) Apply(ctx context.Context, config NodeProtocolConfig) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	config.PolicyFingerprint = nodeProtocolFingerprint(config)
	if err := validateNodeProtocolConfig(config); err != nil {
		return err
	}
	if m.driver != nil && m.config.NodeID != config.NodeID {
		return fmt.Errorf("node protocol listener conflicts with active node_id=%d address=%s port=%d", m.config.NodeID, m.config.ListenAddress, m.config.ListenPort)
	}
	if m.driver != nil && m.config.ListenPort == config.ListenPort && m.config.ListenAddress != config.ListenAddress {
		return fmt.Errorf("node protocol address change would collide with active listener port=%d", config.ListenPort)
	}
	if m.driver != nil && m.config.NodeID == config.NodeID && m.config.Sort == config.Sort {
		if replacement, ok := m.driver.(NodeProtocolListenerReplacement); ok && replacement.RequiresListenerReplacement(m.config, config) {
			if err := m.driver.Validate(config); err != nil {
				return err
			}
			return m.replaceListener(ctx, config)
		}
		if m.driver != nil && config.LegacyInput == nil && (m.config.ListenAddress != config.ListenAddress || m.config.ListenPort != config.ListenPort) {
			if err := m.driver.Validate(config); err != nil {
				return err
			}
			return m.replaceListener(ctx, config)
		}
		if err := m.driver.Validate(config); err != nil {
			return err
		}
		limiters := m.limiters
		if limiters == nil {
			limiters = NewProtocolLimiters()
		}
		sessions := m.sessions
		if sessions == nil {
			sessions = NewProtocolSessionRegistry(nil)
		}
		ipConnections := m.ipConnections
		if ipConnections == nil {
			ipConnections = NewUserIPConnectionRegistry()
		}
		traffic := m.traffic
		if traffic == nil {
			traffic = make(map[int]ProtocolTraffic)
			m.traffic = traffic
		}
		config.Limiters = limiters
		config.Sessions = sessions
		config.Policy = m.newProtocolPolicy(limiters, sessions, traffic, config.Users)
		config.Policy.IPConnections = ipConnections
		if err := m.driver.Apply(ctx, config); err != nil {
			return err
		}
		m.config = cloneNodeProtocolConfig(config)
		limiters.Update(config.NodeSpeedLimit, config.Users)
		policyUsers := append([]ProtocolUser(nil), config.Users...)
		for index := range policyUsers {
			if policyUsers[index].TrafficLimit > 0 {
				m.trafficMu.Lock()
				current := traffic[policyUsers[index].ID]
				m.trafficMu.Unlock()
				if current.Upload <= math.MaxInt64-current.Download && policyUsers[index].TrafficUsed <= math.MaxInt64-(current.Upload+current.Download) {
					policyUsers[index].TrafficUsed += current.Upload + current.Download
				} else {
					policyUsers[index].TrafficUsed = math.MaxInt64
				}
			}
		}
		sessions.Update(policyUsers)
		ipConnections.Update(policyUsers)
		m.sessions = sessions
		m.ipConnections = ipConnections
		for _, user := range policyUsers {
			if user.TrafficLimit > 0 && user.TrafficUsed >= user.TrafficLimit {
				m.sessions.SetTraffic(user.ID, user.TrafficUsed)
			}
		}
		config.Limiters = limiters
		config.Sessions = m.sessions
		config.Policy = m.newProtocolPolicy(limiters, m.sessions, traffic, policyUsers)
		config.Policy.IPConnections = ipConnections
		m.policyMu.Lock()
		m.trafficMu.Lock()
		m.traffic = traffic
		m.trafficMu.Unlock()
		m.policyMu.Unlock()
		m.config = cloneNodeProtocolConfig(config)
		return nil
	}
	if m.driver != nil && config.LegacyInput == nil && m.config.ListenPort == config.ListenPort && m.config.Sort != config.Sort {
		return fmt.Errorf("cannot replace node protocol driver on occupied listen port %d", config.ListenPort)
	}
	return m.replaceDriver(ctx, config)
}

func (m *NodeProtocolManager) policyNeedsRefresh(users []ProtocolUser) bool {
	if m.sessions == nil {
		return true
	}
	for _, user := range users {
		expected := user.Enabled && (user.TrafficLimit <= 0 || user.TrafficUsed < user.TrafficLimit)
		if m.sessions.Authorize(user.ID) != expected {
			return false
		}
	}
	for userID := range m.configUsers() {
		if !protocolUserExists(users, userID) && m.sessions.Authorize(userID) {
			return false
		}
	}
	return true
}

func (m *NodeProtocolManager) configUsers() map[int]struct{} {
	users := make(map[int]struct{}, len(m.config.Users))
	for _, user := range m.config.Users {
		users[user.ID] = struct{}{}
	}
	return users
}

func protocolUserExists(users []ProtocolUser, userID int) bool {
	for _, user := range users {
		if user.ID == userID {
			return true
		}
	}
	return false
}

func (m *NodeProtocolManager) replaceListener(ctx context.Context, config NodeProtocolConfig) error {
	next, err := m.registry.New(config.Sort)
	if err != nil {
		return err
	}
	limiters := NewProtocolLimiters()
	limiters.Update(config.NodeSpeedLimit, config.Users)
	sessions := NewProtocolSessionRegistry(config.Users)
	ipConnections := NewUserIPConnectionRegistry()
	config.Limiters = limiters
	config.Sessions = sessions
	traffic := m.trafficSnapshot()
	if traffic == nil {
		traffic = make(map[int]ProtocolTraffic)
	}
	policyUsers := protocolUsersWithTraffic(config.Users, traffic)
	sessions.Update(policyUsers)
	ipConnections.Update(policyUsers)
	config.Policy = m.newProtocolPolicy(limiters, sessions, traffic, policyUsers)
	config.Policy.IPConnections = ipConnections
	if m.registry.requiresConcreteValidation(config.Sort) {
		if err := next.Validate(config); err != nil {
			return err
		}
	}
	config.Traffic = traffic
	previous := m.driver
	previousConfig := cloneNodeProtocolConfig(m.config)
	previousLimiters, previousSessions := m.limiters, m.sessions
	if err := previous.Stop(ctx); err != nil {
		return fmt.Errorf("stop previous listener failed; old listener remains active: %w", err)
	}
	if err := next.Start(ctx, config); err != nil {
		restored, restoreErr := m.registry.New(previousConfig.Sort)
		if restoreErr == nil {
			previousConfig.Limiters = previousLimiters
			previousConfig.Sessions = previousSessions
			previousPolicyUsers := protocolUsersWithTraffic(previousConfig.Users, traffic)
			previousConfig.Policy = m.newProtocolPolicy(previousLimiters, previousSessions, traffic, previousPolicyUsers)
			previousConfig.Policy.IPConnections = m.ipConnections
			if m.registry.requiresConcreteValidation(previousConfig.Sort) {
				restoreErr = restored.Validate(previousConfig)
			}
			if restoreErr == nil {
				restoreErr = restored.Start(ctx, previousConfig)
			}
		}
		m.limiters, m.sessions = previousLimiters, previousSessions
		if restoreErr != nil {
			return fmt.Errorf("start replacement listener failed: %v; restore previous listener failed: %w", err, restoreErr)
		}
		m.driver = restored
		m.config = cloneNodeProtocolConfig(previousConfig)
		return fmt.Errorf("start replacement listener failed; old listener restored: %w", err)
	}
	m.driver = next
	m.limiters = limiters
	m.sessions = sessions
	ipConnections.Update(policyUsers)
	m.ipConnections = ipConnections
	m.policyMu.Lock()
	m.traffic = traffic
	m.policyMu.Unlock()
	m.config = cloneNodeProtocolConfig(config)
	return nil
}

func (m *NodeProtocolManager) replaceDriver(ctx context.Context, config NodeProtocolConfig) error {
	next, err := m.registry.New(config.Sort)
	if err != nil {
		return err
	}
	limiters := NewProtocolLimiters()
	limiters.Update(config.NodeSpeedLimit, config.Users)
	sessions := NewProtocolSessionRegistry(config.Users)
	ipConnections := NewUserIPConnectionRegistry()
	config.Limiters = limiters
	config.Sessions = sessions
	traffic := m.trafficSnapshot()
	m.policyMu.Lock()
	m.trafficMu.Lock()
	m.traffic = traffic
	m.trafficMu.Unlock()
	m.policyMu.Unlock()
	if traffic == nil {
		traffic = make(map[int]ProtocolTraffic)
	}
	policyUsers := protocolUsersWithTraffic(config.Users, traffic)
	sessions.Update(policyUsers)
	ipConnections.Update(policyUsers)
	config.Policy = m.newProtocolPolicy(limiters, sessions, traffic, policyUsers)
	config.Policy.IPConnections = ipConnections
	if m.registry.requiresConcreteValidation(config.Sort) {
		if err := next.Validate(config); err != nil {
			return err
		}
	}
	if err := next.Start(ctx, config); err != nil {
		return err
	}
	previous := m.driver
	if previous != nil {
		if err := previous.Stop(ctx); err != nil {
			_ = next.Stop(ctx)
			return fmt.Errorf("stop previous node protocol driver: %w", err)
		}
	}
	m.driver = next
	m.limiters = limiters
	m.sessions = sessions
	m.ipConnections = ipConnections
	m.policyMu.Lock()
	m.traffic = traffic
	m.policyMu.Unlock()
	m.config = cloneNodeProtocolConfig(config)
	return nil
}

func protocolUsersWithTraffic(users []ProtocolUser, traffic map[int]ProtocolTraffic) []ProtocolUser {
	usersWithTraffic := append([]ProtocolUser(nil), users...)
	for index := range usersWithTraffic {
		current := traffic[usersWithTraffic[index].ID]
		used := usersWithTraffic[index].TrafficUsed
		if current.Upload > math.MaxInt64-current.Download || used > math.MaxInt64-(current.Upload+current.Download) {
			usersWithTraffic[index].TrafficUsed = math.MaxInt64
			continue
		}
		usersWithTraffic[index].TrafficUsed += current.Upload + current.Download
	}
	return usersWithTraffic
}

func (m *NodeProtocolManager) trafficSnapshot() map[int]ProtocolTraffic {
	m.trafficMu.Lock()
	defer m.trafficMu.Unlock()
	if m.traffic == nil {
		return make(map[int]ProtocolTraffic)
	}
	traffic := make(map[int]ProtocolTraffic, len(m.traffic))
	maps.Copy(traffic, m.traffic)
	return traffic
}

func (m *NodeProtocolManager) Snapshot(ctx context.Context) (NodeProtocolSnapshot, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.driver == nil {
		return NodeProtocolSnapshot{Sort: m.config.Sort, ListenAddress: m.config.ListenAddress, ListenPort: m.config.ListenPort, Users: len(m.config.Users)}, nil
	}
	snapshot, err := m.driver.Snapshot(ctx)
	if err != nil {
		return NodeProtocolSnapshot{}, err
	}
	for userID, transfer := range snapshot.UserTransfer {
		if transfer.Upload < 0 || transfer.Download < 0 || transfer.Upload > math.MaxInt64-transfer.Download {
			m.sessions.SetTraffic(userID, math.MaxInt64)
			continue
		}
		m.trafficMu.Lock()
		current := m.traffic[userID]
		if transfer.Upload > current.Upload {
			current.Upload = transfer.Upload
		}
		if transfer.Download > current.Download {
			current.Download = transfer.Download
		}
		m.traffic[userID] = current
		m.trafficMu.Unlock()
		if m.sessions != nil {
			used := current.Upload + current.Download
			for _, user := range m.config.Users {
				if user.ID == userID {
					if user.TrafficUsed > math.MaxInt64-used {
						used = math.MaxInt64
					} else {
						used += user.TrafficUsed
					}
					break
				}
			}
			m.sessions.SetTraffic(userID, used)
		}
	}
	if snapshot.UserTransfer == nil {
		snapshot.UserTransfer = make(map[int]model.PortTransfer)
	}
	m.trafficMu.Lock()
	if snapshot.UserTransfer == nil {
		snapshot.UserTransfer = make(map[int]model.PortTransfer, len(m.traffic))
	}
	for userID, traffic := range m.traffic {
		snapshot.UserTransfer[userID] = model.PortTransfer{Upload: traffic.Upload, Download: traffic.Download}
	}
	m.trafficMu.Unlock()
	snapshot = m.withOnlineWindow(snapshot)
	snapshot.Sort = m.config.Sort
	snapshot.ListenAddress = m.config.ListenAddress
	snapshot.ListenPort = m.config.ListenPort
	snapshot.Users = len(m.config.Users)
	snapshot.Running = true
	return snapshot, nil
}

func (m *NodeProtocolManager) withOnlineWindow(snapshot NodeProtocolSnapshot) NodeProtocolSnapshot {
	now := m.now()
	m.onlineMu.Lock()
	defer m.onlineMu.Unlock()
	if m.onlineSeen == nil {
		m.onlineSeen = make(map[int]map[string]time.Time)
	}
	for userID, ips := range snapshot.UserOnlineIP {
		if !protocolUserEnabled(m.config.Users, userID) {
			continue
		}
		seen := m.onlineSeen[userID]
		if seen == nil {
			seen = make(map[string]time.Time)
			m.onlineSeen[userID] = seen
		}
		for _, rawIP := range ips {
			ip := strings.TrimSpace(rawIP)
			parsed := net.ParseIP(ip)
			if parsed == nil {
				continue
			}
			seen[parsed.String()] = now
		}
	}
	cutoff := now.Add(-m.onlineTTL)
	active := make(map[int][]string, len(m.onlineSeen))
	for userID, seen := range m.onlineSeen {
		if !protocolUserEnabled(m.config.Users, userID) {
			delete(m.onlineSeen, userID)
			continue
		}
		ips := make([]string, 0, len(seen))
		for ip, lastSeen := range seen {
			if lastSeen.Before(cutoff) {
				delete(seen, ip)
				continue
			}
			ips = append(ips, ip)
		}
		if len(ips) == 0 {
			delete(m.onlineSeen, userID)
			continue
		}
		sort.Strings(ips)
		active[userID] = ips
	}
	for userID := range m.configUsers() {
		if !protocolUserExists(m.config.Users, userID) || !protocolUserEnabled(m.config.Users, userID) {
			delete(m.onlineSeen, userID)
		}
	}
	snapshot.UserOnlineIP = active
	return snapshot
}

func (m *NodeProtocolManager) newProtocolPolicy(limiters *ProtocolLimiters, sessions *ProtocolSessionRegistry, traffic map[int]ProtocolTraffic, users []ProtocolUser) *ProtocolPolicy {
	baseTraffic := make(map[int]int64, len(users))
	for _, user := range users {
		baseTraffic[user.ID] = user.TrafficUsed
	}
	return &ProtocolPolicy{
		Limiters: limiters,
		Sessions: sessions,
		Traffic: func(userID int, upload, download int64) {
			if upload < 0 || download < 0 || userID <= 0 || !protocolUserEnabled(users, userID) {
				return
			}
			m.policyMu.RLock()
			m.trafficMu.Lock()
			current := traffic[userID]
			if current.Upload > int64(^uint64(0)>>1)-upload || current.Download > int64(^uint64(0)>>1)-download {
				m.trafficMu.Unlock()
				sessions.SetTraffic(userID, int64(^uint64(0)>>1))
				m.policyMu.RUnlock()
				return
			}
			if current.Upload+upload > math.MaxInt64-(current.Download+download) {
				m.trafficMu.Unlock()
				sessions.SetTraffic(userID, math.MaxInt64)
				m.policyMu.RUnlock()
				return
			}
			current.Upload += upload
			current.Download += download
			traffic[userID] = current
			m.trafficMu.Unlock()
			used := current.Upload + current.Download
			base := baseTraffic[userID]
			if base > int64(^uint64(0)>>1)-used {
				used = int64(^uint64(0) >> 1)
			} else {
				used += base
			}
			sessions.SetTraffic(userID, used)
			m.policyMu.RUnlock()
		},
		OnlineIP: func(userID int, rawIP string) {
			ip := net.ParseIP(strings.TrimSpace(rawIP))
			if ip == nil || userID <= 0 {
				return
			}
			if !protocolUserEnabled(users, userID) {
				return
			}
			m.onlineMu.Lock()
			if m.onlineSeen == nil {
				m.onlineSeen = make(map[int]map[string]time.Time)
			}
			if m.onlineSeen[userID] == nil {
				m.onlineSeen[userID] = make(map[string]time.Time)
			}
			m.onlineSeen[userID][ip.String()] = m.now()
			m.onlineMu.Unlock()
		},
	}
}

func (m *NodeProtocolManager) Stop(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.driver == nil {
		return nil
	}
	if err := m.driver.Stop(ctx); err != nil {
		return err
	}
	m.driver = nil
	m.config = NodeProtocolConfig{}
	m.limiters = nil
	m.sessions = nil
	m.ipConnections = nil
	m.onlineMu.Lock()
	m.onlineSeen = make(map[int]map[string]time.Time)
	m.onlineMu.Unlock()
	m.policyMu.Lock()
	m.trafficMu.Lock()
	m.traffic = nil
	m.trafficMu.Unlock()
	m.policyMu.Unlock()
	return nil
}

func validateNodeProtocolConfig(config NodeProtocolConfig) error {
	if config.NodeID <= 0 {
		return fmt.Errorf("node protocol node ID must be positive")
	}
	if config.LegacyInput == nil && !(config.Sort == Hysteria2Sort && len(config.ListenPorts) > 0) && (config.ListenPort < 1 || config.ListenPort > 65535) {
		return fmt.Errorf("node protocol listen port must be between 1 and 65535")
	}
	if len(config.ListenPorts) > 0 && config.Sort != Hysteria2Sort {
		return fmt.Errorf("listen port ranges are only supported by Hysteria2")
	}
	if len(config.ListenPorts) > 4096 {
		return fmt.Errorf("node protocol listen port list exceeds 4096 ports")
	}
	for _, port := range config.ListenPorts {
		if port < 1 || port > 65535 {
			return fmt.Errorf("node protocol listen port must be between 1 and 65535")
		}
	}
	if config.LegacyInput == nil && strings.TrimSpace(config.ListenAddress) == "" {
		return fmt.Errorf("node protocol listen address is required")
	}
	if config.Sort == 15 || config.Sort == 17 || config.Sort == AnyTLSSort {
		mode := strings.ToLower(strings.TrimSpace(config.TLSMode))
		if mode != "" && mode != "tls" && mode != "reality" {
			return fmt.Errorf("unsupported node protocol TLS mode=%q", config.TLSMode)
		}
		if (mode == "reality" || config.RealityPrivateKey != "") && (config.LegacyInput == nil || config.TLSMode != "") {
			if config.Sort != 15 {
				return fmt.Errorf("Reality is only supported by VLESS")
			}
		}
		if config.LegacyInput == nil && (config.TLSCertFile == "") != (config.TLSKeyFile == "") {
			return fmt.Errorf("node protocol TLS certificate and key must be configured together")
		}
		if config.LegacyInput == nil && config.RealityPrivateKey != "" && config.Sort != 15 {
			return fmt.Errorf("Reality is only supported by VLESS")
		}
		if config.LegacyInput == nil && mode != "reality" && config.RealityPrivateKey == "" && config.TLSCertFile == "" && config.TLSACMEDomain == "" {
			return fmt.Errorf("VLESS/Hysteria2/AnyTLS listener requires TLS certificate and key or VLESS Reality configuration")
		}
		if config.LegacyInput == nil && config.Sort == 17 && config.RealityPrivateKey != "" {
			return fmt.Errorf("Reality is not supported by Hysteria2")
		}
		if config.Sort == 17 {
			if config.TLSMode != "" && mode != "tls" {
				return fmt.Errorf("Hysteria2 requires standard TLS")
			}
			if config.ObfsType != "" && config.ObfsType != "salamander" {
				return fmt.Errorf("unsupported Hysteria2 obfuscation type=%q", config.ObfsType)
			}
			if (config.ObfsType == "") != (config.ObfsPassword == "") {
				return fmt.Errorf("Hysteria2 Salamander type and password must be configured together")
			}
			if config.ObfsType == "salamander" && (len([]byte(config.ObfsPassword)) < 4 || len([]byte(config.ObfsPassword)) > 128 || strings.ContainsAny(config.ObfsPassword, ";|\r\n")) {
				return fmt.Errorf("invalid Hysteria2 Salamander password")
			}
			if config.Transport != "" && !strings.EqualFold(config.Transport, "quic") {
				return fmt.Errorf("Hysteria2 transport must be QUIC")
			}
		}
		if config.Sort == 15 {
			transport := strings.ToLower(strings.TrimSpace(config.Transport))
			if transport == "" {
				transport = "tcp"
			}
			if transport != "tcp" && transport != "ws" && transport != "websocket" && transport != "grpc" && transport != "http" && transport != "httpupgrade" && transport != "quic" {
				return fmt.Errorf("unsupported VLESS transport=%q", config.Transport)
			}
			if transport == "grpc" && strings.TrimSpace(config.ServiceName) == "" {
				return fmt.Errorf("VLESS gRPC service name is required")
			}
			if config.Flow != "" && config.Flow != "xtls-rprx-vision" {
				return fmt.Errorf("unsupported VLESS flow=%q", config.Flow)
			}
			if config.Flow != "" && (mode != "reality" || transport != "tcp") {
				return fmt.Errorf("VLESS Vision requires TCP + Reality")
			}
			if config.PacketEncoding != "" && config.PacketEncoding != "packetaddr" && config.PacketEncoding != "xudp" {
				return fmt.Errorf("unsupported VLESS packet encoding=%q", config.PacketEncoding)
			}
		}
	}
	if config.NodeSpeedLimit < 0 || math.IsNaN(config.NodeSpeedLimit) || math.IsInf(config.NodeSpeedLimit, 0) {
		return fmt.Errorf("node protocol node speed limit must be finite and non-negative")
	}
	seen := make(map[int]struct{}, len(config.Users))
	for _, user := range config.Users {
		if user.ID <= 0 {
			return fmt.Errorf("node protocol user ID must be positive")
		}
		if _, exists := seen[user.ID]; exists {
			return fmt.Errorf("duplicate node protocol user ID=%d", user.ID)
		}
		seen[user.ID] = struct{}{}
		if user.SpeedLimit < 0 || math.IsNaN(user.SpeedLimit) || math.IsInf(user.SpeedLimit, 0) {
			return fmt.Errorf("node protocol user speed limit must be finite and non-negative: user_id=%d", user.ID)
		}
		if user.TrafficUsed < 0 || user.TrafficLimit < 0 {
			return fmt.Errorf("node protocol traffic counters must be non-negative: user_id=%d", user.ID)
		}
		if user.MaxConnections < 0 {
			return fmt.Errorf("node protocol max connections must be non-negative: user_id=%d", user.ID)
		}
		if config.LegacyInput == nil && strings.TrimSpace(user.Credential) == "" {
			return fmt.Errorf("node protocol user credential is empty: user_id=%d", user.ID)
		}
	}
	return nil
}

func cloneNodeProtocolConfig(config NodeProtocolConfig) NodeProtocolConfig {
	config.ListenPorts = append([]int(nil), config.ListenPorts...)
	config.Users = append([]ProtocolUser(nil), config.Users...)
	if config.LegacyInput != nil {
		input := *config.LegacyInput
		input.Users = append([]model.User(nil), config.LegacyInput.Users...)
		input.Rules = append([]model.DetectRule(nil), config.LegacyInput.Rules...)
		input.ATP.Users = append([]model.User(nil), config.LegacyInput.ATP.Users...)
		input.ATP.Rules = append([]model.DetectRule(nil), config.LegacyInput.ATP.Rules...)
		config.LegacyInput = &input
	}
	return config
}

func nodeProtocolFingerprint(config NodeProtocolConfig) string {
	users := append([]ProtocolUser(nil), config.Users...)
	sort.Slice(users, func(i, j int) bool { return users[i].ID < users[j].ID })
	state := struct {
		NodeID            int
		Sort              int
		ListenAddress     string
		ListenPort        int
		ListenPorts       []int
		TLSMode           string
		TLSCertFile       string
		TLSKeyFile        string
		TLSACMEDomain     string
		RealityPrivateKey string
		RealityServerName string
		RealityServer     string
		RealityPort       int
		RealityShortID    string
		Transport         string
		TransportPath     string
		ServiceName       string
		Flow              string
		PacketEncoding    string
		ObfsType          string
		ObfsPassword      string
		NodeSpeedLimit    float64
		Users             []ProtocolUser
		LegacyInput       *SyncInput
	}{config.NodeID, config.Sort, config.ListenAddress, config.ListenPort, config.ListenPorts, config.TLSMode, config.TLSCertFile, config.TLSKeyFile, config.TLSACMEDomain, config.RealityPrivateKey, config.RealityServerName, config.RealityServer, config.RealityPort, config.RealityShortID, config.Transport, config.TransportPath, config.ServiceName, config.Flow, config.PacketEncoding, config.ObfsType, config.ObfsPassword, config.NodeSpeedLimit, users, config.LegacyInput}
	encoded, _ := json.Marshal(state)
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:])
}

func protocolUserEnabled(users []ProtocolUser, userID int) bool {
	for _, user := range users {
		if user.ID == userID {
			return user.Enabled
		}
	}
	return false
}
