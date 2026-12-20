package runtime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jashok5/shadowsocks-go/internal/model"

	"go.uber.org/zap"
)

const (
	reconcileOpTimeout = 20 * time.Second
)

var legacyNodeProtocolSorts = []int{0, 11, 12, 13, 14, 16}

type serverState struct {
	Port   int
	UserID int
	Cfg    PortConfig
}

type MemoryManager struct {
	log     *zap.Logger
	drv     Driver
	workers int

	mu                sync.RWMutex
	nodeInfo          model.NodeInfo
	rules             []model.DetectRule
	servers           map[int]serverState
	protocols         *NodeProtocolRouter
	realityPrivateKey string
	ipConnections     *UserIPConnectionRegistry
}

func (m *MemoryManager) SetVLESSRealityPrivateKey(privateKey string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.realityPrivateKey = privateKey
}

func nodeProtocolConfig(in SyncInput, localRealityPrivateKey ...string) (NodeProtocolConfig, error) {
	if in.NodeID <= 0 {
		return NodeProtocolConfig{}, fmt.Errorf("node protocol node ID must be positive")
	}
	parts := strings.Split(in.NodeInfo.Server, ";")
	address := "0.0.0.0"
	port := 0
	parameters := make(map[string]string)
	unsupportedVLESSOptions := make(map[string]struct{})
	for _, section := range parts[1:] {
		for parameter := range strings.SplitSeq(section, "|") {
			key, value, ok := strings.Cut(parameter, "=")
			if ok {
				key, value = strings.TrimSpace(key), strings.TrimSpace(value)
				parameters[key] = value
				normalized := strings.NewReplacer("_", "", "-", "", ".", "").Replace(strings.ToLower(key))
				switch normalized {
				case "multiplex", "mux", "ech", "tlsech", "echconfig", "echkey", "echconfiglist", "maxearlydata", "earlydataheadername", "earlydata", "websocketearlydata":
					unsupportedVLESSOptions[key] = struct{}{}
				}
			}
		}
	}
	if in.NodeInfo.Sort == 15 {
		for key := range unsupportedVLESSOptions {
			normalized := strings.NewReplacer("_", "", "-", "", ".", "").Replace(strings.ToLower(key))
			switch normalized {
			case "multiplex", "mux":
				return NodeProtocolConfig{}, fmt.Errorf("unsupported VLESS option %q: multiplex is not supported", key)
			case "ech", "tlsech", "echconfig", "echkey", "echconfiglist":
				return NodeProtocolConfig{}, fmt.Errorf("unsupported VLESS option %q: TLS ECH is not supported", key)
			case "maxearlydata", "earlydataheadername", "earlydata", "websocketearlydata":
				return NodeProtocolConfig{}, fmt.Errorf("unsupported VLESS option %q: WebSocket early data is not supported", key)
			}
		}
	}
	var tlsCertFile, tlsKeyFile, tlsACMEDomain, realityPrivateKey, realityServerName, realityShortID, realityTarget, packetEncoding, tlsMode string
	var obfsType, obfsPassword string
	var hysteriaPorts string
	transport, transportPath, serviceName, flow := "tcp", "", "", ""
	if in.NodeInfo.Sort == 15 && len(parts) > 1 && !strings.Contains(parts[1], "=") {
		parsed, err := strconv.Atoi(parts[1])
		if err != nil {
			return NodeProtocolConfig{}, fmt.Errorf("invalid VLESS listen port: %w", err)
		}
		port = parsed
		if len(parts) > 3 && strings.TrimSpace(parts[3]) != "" {
			transport = strings.TrimSpace(parts[3])
		}
		if len(parts) > 4 && strings.TrimSpace(parts[4]) != "" {
			tlsMode = strings.TrimSpace(parts[4])
		}
		if transport == "tls" {
			transport, tlsMode = "tcp", "tls"
		}
	} else if (in.NodeInfo.Sort == 17 || in.NodeInfo.Sort == 18) && len(parts) > 1 && !strings.Contains(parts[1], "=") {
		parsed, err := strconv.Atoi(parts[1])
		if err != nil {
			protocol := "Hysteria2"
			if in.NodeInfo.Sort == AnyTLSSort {
				protocol = "AnyTLS"
			}
			return NodeProtocolConfig{}, fmt.Errorf("invalid %s listen port: %w", protocol, err)
		}
		port = parsed
	} else if value := parameters["port"]; value != "" {
		parsed, err := strconv.Atoi(value)
		if err != nil {
			return NodeProtocolConfig{}, fmt.Errorf("invalid node protocol listen port: %w", err)
		}
		port = parsed
	}
	for key, target := range map[string]*string{
		"cert_file": &tlsCertFile, "tls_cert": &tlsCertFile, "tls_cert_file": &tlsCertFile, "acme_domain": &tlsACMEDomain, "tls_acme_domain": &tlsACMEDomain,
		"key_file": &tlsKeyFile, "tls_key": &tlsKeyFile, "tls_key_file": &tlsKeyFile,
		"reality_server_name": &realityServerName, "reality_short_id": &realityShortID, "short_id": &realityShortID, "tls_mode": &tlsMode,
		"transport": &transport, "path": &transportPath, "service_name": &serviceName, "servicename": &serviceName, "flow": &flow,
		"reality_target": &realityTarget, "packet_encoding": &packetEncoding,
	} {
		if value := parameters[key]; value != "" {
			*target = value
		}
	}
	if in.NodeInfo.Sort == 17 {
		obfsType = strings.ToLower(parameters["obfs"])
		obfsPassword = parameters["obfs_password"]
		if parameters["obfs_type"] != "" {
			obfsType = strings.ToLower(parameters["obfs_type"])
		}
		hysteriaPorts = parameters["server_ports"]
		transport = strings.ToLower(parameters["transport"])
		if transport == "" {
			transport = "quic"
		}
	}
	if value := parameters["host"]; value != "" {
		realityServerName = value
	}
	if tlsACMEDomain == "" && (in.NodeInfo.Sort == 15 || in.NodeInfo.Sort == 17 || in.NodeInfo.Sort == 18) && !strings.EqualFold(tlsMode, "reality") && tlsCertFile == "" {
		tlsACMEDomain = realityServerName
	}
	if value := parameters["shortId"]; value != "" {
		realityShortID = value
	}
	if value := parameters["serviceName"]; value != "" {
		serviceName = value
	}
	if in.NodeInfo.Sort == AnyTLSSort {
		tlsMode = "tls"
	}
	if len(localRealityPrivateKey) > 0 && strings.EqualFold(tlsMode, "reality") {
		realityPrivateKey = localRealityPrivateKey[0]
	}
	realityServer := ""
	if len(parts) > 0 {
		realityServer = strings.TrimSpace(parts[0])
	}
	if realityServer != "" && port > 0 {
		realityServer = net.JoinHostPort(strings.Trim(realityServer, "[]"), strconv.Itoa(port))
	}
	if realityTarget != "" && in.NodeInfo.Sort == 15 && strings.EqualFold(tlsMode, "reality") {
		realityServer = realityTarget
	}
	config := NodeProtocolConfig{NodeID: in.NodeID, Sort: in.NodeInfo.Sort, ListenAddress: address, ListenPort: port, NodeSpeedLimit: in.NodeInfo.NodeSpeedLimit, TLSMode: tlsMode, TLSCertFile: tlsCertFile, TLSKeyFile: tlsKeyFile, TLSACMEDomain: tlsACMEDomain, RealityPrivateKey: realityPrivateKey, RealityServerName: realityServerName, RealityServer: realityServer, RealityShortID: realityShortID, Transport: transport, TransportPath: transportPath, ServiceName: serviceName, Flow: flow, PacketEncoding: packetEncoding, ObfsType: obfsType, ObfsPassword: obfsPassword}
	if in.NodeInfo.Sort == Hysteria2Sort && hysteriaPorts != "" {
		ports, err := parseHysteriaPorts(hysteriaPorts)
		if err != nil {
			return NodeProtocolConfig{}, err
		}
		config.ListenPorts = ports
		if port == 0 {
			config.ListenPort = ports[0]
		}
	}
	for _, user := range in.Users {
		if user.ID <= 0 {
			continue
		}
		credential := user.UUID
		if in.NodeInfo.Sort == 15 || in.NodeInfo.Sort == 17 || in.NodeInfo.Sort == 18 {
			if credential == "" {
				protocol := "VLESS"
				if in.NodeInfo.Sort == 17 {
					protocol = "Hysteria2"
				} else if in.NodeInfo.Sort == AnyTLSSort {
					protocol = "AnyTLS"
				}
				return NodeProtocolConfig{}, fmt.Errorf("%s user credential is empty: user_id=%d", protocol, user.ID)
			}
		} else if credential == "" {
			credential = user.Passwd
		}
		config.Users = append(config.Users, ProtocolUser{
			ID: user.ID, Credential: credential, SpeedLimit: user.NodeSpeed,
			MaxConnections: user.NodeConnector, Enabled: true,
			DisconnectIP: splitDisconnectIPs(user.DisconnectIP),
			TrafficUsed:  safeTrafficUsed(user.Upload, user.Download), TrafficLimit: user.TransferEnable,
		})
	}
	return config, nil
}

func parseHysteriaPorts(value string) ([]int, error) {
	ports := make([]int, 0)
	for _, item := range strings.Split(value, ",") {
		if item == "" {
			return nil, fmt.Errorf("invalid Hysteria2 port range %q", item)
		}
		bounds := strings.Split(item, "-")
		if len(bounds) > 2 {
			return nil, fmt.Errorf("invalid Hysteria2 port range %q", item)
		}
		start, err := strconv.Atoi(bounds[0])
		if err != nil || start < 1 || start > 65535 {
			return nil, fmt.Errorf("invalid Hysteria2 port range %q", item)
		}
		end := start
		if len(bounds) == 2 {
			end, err = strconv.Atoi(bounds[1])
			if err != nil || end < start || end > 65535 || end-start > 4096 {
				return nil, fmt.Errorf("invalid or excessive Hysteria2 port range %q", item)
			}
		}
		for port := start; port <= end; port++ {
			if !slices.Contains(ports, port) {
				ports = append(ports, port)
			}
		}
	}
	if len(ports) > 4096 {
		return nil, fmt.Errorf("Hysteria2 port list exceeds 4096 ports")
	}
	return ports, nil
}

func legacyNodeProtocolConfig(in SyncInput) (NodeProtocolConfig, error) {
	config := NodeProtocolConfig{
		NodeID:         in.NodeID,
		Sort:           in.NodeInfo.Sort,
		NodeSpeedLimit: in.NodeInfo.NodeSpeedLimit,
		LegacyInput:    &in,
	}
	for _, user := range in.Users {
		credential := user.UUID
		if credential == "" {
			credential = user.Passwd
		}
		config.Users = append(config.Users, ProtocolUser{
			ID:             user.ID,
			Credential:     credential,
			SpeedLimit:     user.NodeSpeed,
			MaxConnections: user.NodeConnector,
			DisconnectIP:   splitDisconnectIPs(user.DisconnectIP),
			Enabled:        true,
			TrafficUsed:    safeTrafficUsed(user.Upload, user.Download),
			TrafficLimit:   user.TransferEnable,
		})
	}
	return config, validateNodeProtocolConfig(config)
}

func safeTrafficUsed(upload, download int64) int64 {
	if upload < 0 || download < 0 || upload > int64(^uint64(0)>>1)-download {
		return int64(^uint64(0) >> 1)
	}
	return upload + download
}

func NewMemoryManagerWithDriver(log *zap.Logger, drv Driver, workers int) *MemoryManager {
	if workers <= 0 {
		workers = 1
	}
	return &MemoryManager{
		log:           log,
		drv:           drv,
		workers:       workers,
		servers:       make(map[int]serverState),
		ipConnections: NewUserIPConnectionRegistry(),
	}
}

func (m *MemoryManager) SetNodeProtocolRegistry(registry *NodeProtocolRegistry) error {
	router, err := NewNodeProtocolRouter(registry)
	if err != nil {
		return err
	}
	for _, sort := range legacyNodeProtocolSorts {
		if registry.Registered(sort) {
			continue
		}
		if err := registry.Register(sort, func() NodeProtocolDriver {
			return &legacyNodeProtocolDriver{manager: m, sort: sort}
		}); err != nil {
			return err
		}
	}
	m.protocols = router
	return nil
}

type opKind string

const (
	opStart  opKind = "start"
	opReload opKind = "reload"
	opStop   opKind = "stop"
)

type reconcileOp struct {
	kind opKind
	port int
	cfg  PortConfig
}

func (m *MemoryManager) Sync(ctx context.Context, in SyncInput) error {
	if m.protocols != nil {
		if !m.protocols.registry.Registered(in.NodeInfo.Sort) {
			return fmt.Errorf("unsupported node protocol sort=%d node_id=%d", in.NodeInfo.Sort, in.NodeID)
		}
		var config NodeProtocolConfig
		var err error
		if isLegacyNodeProtocolSort(in.NodeInfo.Sort) {
			config, err = legacyNodeProtocolConfig(in)
		} else {
			m.mu.RLock()
			localPrivateKey := m.realityPrivateKey
			m.mu.RUnlock()
			config, err = nodeProtocolConfig(in, localPrivateKey)
		}
		if err != nil {
			return err
		}
		if err := m.protocols.Apply(ctx, config); err != nil {
			return err
		}
		if err := m.protocols.RemoveOtherNodes(ctx, in.NodeID); err != nil {
			return err
		}
		return nil
	}
	return m.syncLegacy(ctx, in)
}

func protocolUsersForIPLimit(users []model.User) []ProtocolUser {
	policies := make([]ProtocolUser, 0, len(users))
	for _, user := range users {
		if user.ID > 0 {
			policies = append(policies, ProtocolUser{ID: user.ID, MaxConnections: user.NodeConnector, Enabled: true, DisconnectIP: splitDisconnectIPs(user.DisconnectIP)})
		}
	}
	return policies
}

func (m *MemoryManager) syncLegacy(ctx context.Context, in SyncInput) error {
	in.ATP.IPConnections = m.ipConnections
	if atpDrv, ok := m.drv.(ATPAwareDriver); ok {
		if err := atpDrv.ApplyATP(ctx, in.ATP); err != nil {
			return err
		}
		m.ipConnections.Update(protocolUsersForIPLimit(in.ATP.Users))
		m.mu.Lock()
		m.nodeInfo = in.NodeInfo
		m.rules = append(m.rules[:0], in.Rules...)
		m.servers = make(map[int]serverState)
		m.mu.Unlock()
		m.log.Info("runtime sync reconciled",
			zap.Int("input_users", len(in.Users)),
			zap.Int("effective_users", len(in.Users)),
			zap.Int("desired", 0),
			zap.Int("active", 0),
			zap.Int("added", 0),
			zap.Int("updated", 0),
			zap.Int("removed", 0),
			zap.Int("unsupported_skipped", 0),
		)
		return nil
	}

	onUnsupported := strings.ToLower(strings.TrimSpace(in.Runtime.OnUnsupportedCipher))
	if onUnsupported == "" {
		onUnsupported = "skip"
	}
	muUsers := make(map[int]string)
	muUserSpeed := make(map[int]float64)
	muHostsByUserID := buildMUHostMap(in.Users, in.MUHost)
	effectiveUsers := normalizeUsers(in.Users, in.NodeInfo)
	for _, u := range in.Users {
		if u.IsMultiUser == 0 {
			muUsers[u.ID] = u.Passwd
			muUserSpeed[u.ID] = resolveSpeedLimit(in.NodeInfo.NodeSpeedLimit, u.NodeSpeed)
		}
	}

	users := effectiveUsers
	policies := protocolUsersForIPLimit(in.Users)
	buckets := classifyRules(in.Rules)
	ruleHash := hashRuleBuckets(buckets)
	muHosts := collectMUHosts(muHostsByUserID)
	muUsersHash := hashUsers(muUsers)
	muHostsHash := hashMUHosts(muHosts)

	next := make(map[int]serverState, len(users))
	unsupportedSkipped := 0
	for _, u := range users {
		if !isCipherSupported(u.Method) && !(isMultiProtocolDriver(m.drv) && isSSRProtocol(u.Protocol)) {
			err := fmt.Errorf("unsupported cipher for user_id=%d port=%d method=%s", u.ID, u.Port, u.Method)
			if onUnsupported == "fail" {
				return err
			}
			unsupportedSkipped++
			m.log.Warn("skip user due to unsupported cipher", zap.Int("user_id", u.ID), zap.Int("port", u.Port), zap.String("method", u.Method))
			continue
		}
		port := effectivePort(u, in.NodeInfo)
		cfg := buildPortConfig(u, in.NodeInfo, buckets, ruleHash, in.Runtime)
		cfg.IPConnections = m.ipConnections
		if u.IsMultiUser != 0 {
			cfg.Users = muUsers
			cfg.UserSpeed = muUserSpeed
			cfg.MUHosts = muHosts
			cfg.Fingerprint = buildFingerprintWithSharedHashes(u, in.NodeInfo, ruleHash, muUsersHash, muHostsHash)
		}
		next[port] = serverState{
			Port:   port,
			UserID: u.ID,
			Cfg:    cfg,
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	added := 0
	updated := 0
	removed := 0
	ops := make([]reconcileOp, 0, len(next)+len(m.servers))

	for port, old := range m.servers {
		nv, ok := next[port]
		if !ok {
			ops = append(ops, reconcileOp{kind: opStop, port: port})
			removed++
			continue
		}
		if old.Cfg.Fingerprint != nv.Cfg.Fingerprint || old.UserID != nv.UserID {
			ops = append(ops, reconcileOp{kind: opReload, port: port, cfg: nv.Cfg})
			updated++
		}
	}

	for port, nv := range next {
		if _, ok := m.servers[port]; !ok {
			ops = append(ops, reconcileOp{kind: opStart, port: port, cfg: nv.Cfg})
			added++
		}
	}

	if err := m.applyOps(ctx, ops); err != nil {
		return err
	}
	m.ipConnections.Update(policies)

	m.servers = next

	m.nodeInfo = in.NodeInfo
	m.rules = append(m.rules[:0], in.Rules...)

	m.log.Info("runtime sync reconciled",
		zap.Int("mu_only", in.NodeInfo.MUOnly),
		zap.Int("input_users", len(in.Users)),
		zap.Int("auth_users", len(muUsers)),
		zap.Int("effective_users", len(users)),
		zap.Int("desired", len(next)),
		zap.Int("active", len(next)),
		zap.Int("added", added),
		zap.Int("updated", updated),
		zap.Int("removed", removed),
		zap.Int("unsupported_skipped", unsupportedSkipped),
	)
	return nil
}

func isNodeProtocolSort(sort int) bool {
	return sort == 15 || sort == 17 || sort == 18
}

func isLegacyNodeProtocolSort(sort int) bool {
	return slices.Contains(legacyNodeProtocolSorts, sort)
}

func (m *MemoryManager) applyOps(ctx context.Context, ops []reconcileOp) error {
	if len(ops) == 0 {
		return nil
	}
	jobs := make(chan reconcileOp)
	errCh := make(chan error, 1)

	workers := min(m.workers, len(ops))
	if workers <= 0 {
		workers = 1
	}

	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Go(func() {
			for op := range jobs {
				var err error
				opCtx, cancel := context.WithTimeout(ctx, reconcileOpTimeout)
				switch op.kind {
				case opStart:
					err = m.drv.Start(opCtx, op.cfg)
				case opReload:
					err = m.drv.Reload(opCtx, op.cfg)
				case opStop:
					err = m.drv.Stop(opCtx, op.port)
				default:
					err = fmt.Errorf("unknown op kind: %s", op.kind)
				}
				cancel()
				if err != nil {
					select {
					case errCh <- fmt.Errorf("%s port %d failed: %w", op.kind, op.port, err):
					default:
					}
					return
				}
			}
		})
	}

	for _, op := range ops {
		select {
		case <-ctx.Done():
			close(jobs)
			wg.Wait()
			return ctx.Err()
		case err := <-errCh:
			close(jobs)
			wg.Wait()
			return err
		case jobs <- op:
		}
	}
	close(jobs)
	wg.Wait()

	select {
	case err := <-errCh:
		return err
	default:
		return nil
	}
}

func (m *MemoryManager) Snapshot(ctx context.Context) (Snapshot, error) {
	m.mu.RLock()
	portUser := make(map[int]int, len(m.servers))
	for port, s := range m.servers {
		portUser[port] = s.UserID
	}
	defer m.mu.RUnlock()

	driverSnap, err := m.drv.Snapshot(ctx)
	if err != nil {
		return Snapshot{}, err
	}

	onlineIP := make(map[int][]string)
	userOnlineIP := make(map[int][]string)
	for port, ips := range driverSnap.OnlineIP {
		uid, ok := portUser[port]
		if !ok {
			continue
		}
		onlineIP[uid] = append(onlineIP[uid], ips...)
	}
	if len(driverSnap.UserOnlineIP) > 0 {
		userOnlineIP = driverSnap.UserOnlineIP
	}

	detect := make(map[int][]int)
	for port, ids := range driverSnap.Detect {
		uid, ok := portUser[port]
		if !ok {
			continue
		}
		detect[uid] = append(detect[uid], ids...)
	}
	if len(driverSnap.UserDetect) > 0 {
		detect = driverSnap.UserDetect
	}

	snapshot := Snapshot{
		Transfer:     driverSnap.Transfer,
		UserTransfer: driverSnap.UserTransfer,
		PortUser:     portUser,
		OnlineIP:     onlineIP,
		UserOnlineIP: userOnlineIP,
		Detect:       detect,
		UserDetect:   driverSnap.UserDetect,
		WrongIP:      driverSnap.WrongIP,
	}
	if m.protocols == nil {
		return snapshot, nil
	}
	protocols, err := m.protocols.SnapshotAll(ctx)
	if err != nil {
		return Snapshot{}, err
	}
	if snapshot.UserTransfer == nil {
		snapshot.UserTransfer = make(map[int]model.PortTransfer)
	}
	if snapshot.UserOnlineIP == nil {
		snapshot.UserOnlineIP = make(map[int][]string)
	}
	snapshot.NodeProtocols = protocols
	for _, protocol := range protocols {
		for userID, transfer := range protocol.UserTransfer {
			current := snapshot.UserTransfer[userID]
			if transfer.Upload < 0 || transfer.Download < 0 || current.Upload > int64(^uint64(0)>>1)-transfer.Upload || current.Download > int64(^uint64(0)>>1)-transfer.Download {
				return Snapshot{}, fmt.Errorf("node protocol traffic counter overflow: user_id=%d", userID)
			}
			snapshot.UserTransfer[userID] = model.PortTransfer{Upload: current.Upload + transfer.Upload, Download: current.Download + transfer.Download}
		}
		for userID, ips := range protocol.UserOnlineIP {
			snapshot.UserOnlineIP[userID] = append(snapshot.UserOnlineIP[userID], ips...)
		}
	}
	return snapshot, nil
}

func (m *MemoryManager) Stop(ctx context.Context) error {
	if m.protocols != nil {
		if err := m.protocols.Stop(ctx); err != nil {
			return err
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	count := len(m.servers)
	if err := m.drv.Close(ctx); err != nil {
		return err
	}
	m.servers = make(map[int]serverState)
	m.log.Info("runtime manager stopped", zap.Int("servers", count))
	m.ipConnections.Update(nil)
	return nil
}

func (m *MemoryManager) Driver() Driver {
	return m.drv
}

func normalizeUsers(users []model.User, node model.NodeInfo) []model.User {
	out := make([]model.User, 0, len(users))
	for _, u := range users {
		switch node.MUOnly {
		case 1:
			if u.IsMultiUser == 0 {
				continue
			}
		case -1:
			if u.IsMultiUser != 0 {
				continue
			}
		}
		out = append(out, u)
	}
	return out
}

func effectivePort(u model.User, node model.NodeInfo) int {
	if node.MUOnly != -1 && u.IsMultiUser != 0 {
		return u.Port + node.PortOffset
	}
	return u.Port
}

func buildFingerprint(u model.User, node model.NodeInfo, ruleHash string) string {
	cfg := struct {
		ID             int
		Port           int
		Passwd         string
		Method         string
		Protocol       string
		ProtocolParam  string
		Obfs           string
		ObfsParam      string
		ForbiddenIP    string
		ForbiddenPort  string
		NodeSpeedLimit float64
		NodeTraffic    float64
		NodeMUOnly     int
		IsMultiUser    int
		RulesHash      string
	}{
		ID:             u.ID,
		Port:           u.Port,
		Passwd:         u.Passwd,
		Method:         u.Method,
		Protocol:       u.Protocol,
		ProtocolParam:  u.ProtocolParam,
		Obfs:           u.Obfs,
		ObfsParam:      u.ObfsParam,
		ForbiddenIP:    u.ForbiddenIP,
		ForbiddenPort:  u.ForbiddenPort,
		NodeSpeedLimit: node.NodeSpeedLimit,
		NodeTraffic:    node.TrafficRate,
		NodeMUOnly:     node.MUOnly,
		IsMultiUser:    u.IsMultiUser,
		RulesHash:      ruleHash,
	}
	b, _ := json.Marshal(cfg)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func hashRuleBuckets(buckets DetectBuckets) string {
	if len(buckets.Text) == 0 && len(buckets.Hex) == 0 {
		return ""
	}
	type item struct {
		ID    int
		Regex string
		Kind  string
	}
	all := make([]item, 0, len(buckets.Text)+len(buckets.Hex))
	for id, regex := range buckets.Text {
		all = append(all, item{ID: id, Regex: regex, Kind: "text"})
	}
	for id, regex := range buckets.Hex {
		all = append(all, item{ID: id, Regex: regex, Kind: "hex"})
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].ID != all[j].ID {
			return all[i].ID < all[j].ID
		}
		if all[i].Kind != all[j].Kind {
			return all[i].Kind < all[j].Kind
		}
		return all[i].Regex < all[j].Regex
	})
	b, _ := json.Marshal(all)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func classifyRules(rules []model.DetectRule) DetectBuckets {
	b := DetectBuckets{Text: make(map[int]string), Hex: make(map[int]string)}
	for _, r := range rules {
		if r.Type == 1 {
			b.Text[r.ID] = r.Regex
			continue
		}
		b.Hex[r.ID] = r.Regex
	}
	return compileDetectBuckets(b)
}

func buildPortConfig(u model.User, node model.NodeInfo, buckets DetectBuckets, ruleHash string, opts Options) PortConfig {
	port := effectivePort(u, node)
	users := map[int]string{}
	if u.IsMultiUser != 0 {
		users[u.ID] = u.Passwd
	}
	return PortConfig{
		Port:           port,
		SourcePort:     u.Port,
		UserID:         u.ID,
		Password:       u.Passwd,
		Users:          users,
		Method:         u.Method,
		Protocol:       u.Protocol,
		ProtocolParam:  u.ProtocolParam,
		Obfs:           u.Obfs,
		ObfsParam:      u.ObfsParam,
		ForbiddenIP:    u.ForbiddenIP,
		ForbiddenPort:  u.ForbiddenPort,
		NodeSpeedLimit: resolveSpeedLimit(node.NodeSpeedLimit, u.NodeSpeed),
		NodeTraffic:    node.TrafficRate,
		IsMultiUser:    u.IsMultiUser != 0,
		MUHosts:        nil,
		DialTimeout:    opts.DialTimeout,
		DNSResolver:    strings.TrimSpace(opts.DNSResolver),
		DNSPreferIPv4:  opts.DNSPreferIPv4,
		Detect:         buckets,
		Fingerprint:    buildFingerprintWithUsers(u, node, ruleHash, users, nil),
	}
}

func buildFingerprintWithUsers(u model.User, node model.NodeInfo, ruleHash string, users map[int]string, muHosts []string) string {
	usersHash := hashUsers(users)
	hostHash := hashMUHosts(muHosts)
	return buildFingerprintWithSharedHashes(u, node, ruleHash, usersHash, hostHash)
}

func buildFingerprintWithSharedHashes(u model.User, node model.NodeInfo, ruleHash, usersHash, hostHash string) string {
	return buildFingerprint(u, node, ruleHash+"|"+usersHash+"|"+hostHash)
}

func hashUsers(users map[int]string) string {
	if len(users) == 0 {
		return ""
	}
	type item struct {
		UID  int
		Pass string
	}
	arr := make([]item, 0, len(users))
	for uid, pass := range users {
		arr = append(arr, item{UID: uid, Pass: pass})
	}
	sort.Slice(arr, func(i, j int) bool {
		if arr[i].UID != arr[j].UID {
			return arr[i].UID < arr[j].UID
		}
		return arr[i].Pass < arr[j].Pass
	})
	b, _ := json.Marshal(arr)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func hashDisconnectPolicies(limits map[int]int, disconnect map[int][]string) string {
	ids := make([]int, 0, len(limits))
	for userID := range limits {
		ids = append(ids, userID)
	}
	sort.Ints(ids)
	items := make([]struct {
		UserID  int
		Limit   int
		Blocked []string
	}, 0, len(ids))
	for _, userID := range ids {
		blocked := append([]string(nil), disconnect[userID]...)
		sort.Strings(blocked)
		items = append(items, struct {
			UserID  int
			Limit   int
			Blocked []string
		}{UserID: userID, Limit: limits[userID], Blocked: blocked})
	}
	encoded, _ := json.Marshal(items)
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:])
}

func hashMUHosts(hosts []string) string {
	if len(hosts) == 0 {
		return ""
	}
	cp := make([]string, 0, len(hosts))
	for _, h := range hosts {
		h = strings.TrimSpace(h)
		if h == "" {
			continue
		}
		cp = append(cp, h)
	}
	if len(cp) == 0 {
		return ""
	}
	sort.Strings(cp)
	b, _ := json.Marshal(cp)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func resolveSpeedLimit(node, user float64) float64 {
	if node < 0 {
		node = 0
	}
	if user < 0 {
		user = 0
	}
	if node == 0 && user == 0 {
		return 0
	}
	if node == 0 {
		return user
	}
	if user == 0 {
		return node
	}
	if node < user {
		return node
	}
	return user
}
