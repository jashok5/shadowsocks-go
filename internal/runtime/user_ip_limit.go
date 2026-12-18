package runtime

import (
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"time"
)

type UserIPConnectionRegistry struct {
	mu       sync.Mutex
	policies map[int]userIPPolicy
	active   map[int]map[string]map[uint64]func()
	packets  map[int]map[string]time.Time
	nextID   uint64
}

type userIPPolicy struct {
	limit  int
	banned map[string]struct{}
}

func NewUserIPConnectionRegistry() *UserIPConnectionRegistry {
	return &UserIPConnectionRegistry{policies: make(map[int]userIPPolicy), active: make(map[int]map[string]map[uint64]func()), packets: make(map[int]map[string]time.Time)}
}

func splitDisconnectIPs(value string) []string {
	parts := strings.Split(value, ",")
	ips := make([]string, 0, len(parts))
	for _, part := range parts {
		if ip := normalizeClientIP(part); ip != "" {
			ips = append(ips, ip)
		}
	}
	sort.Strings(ips)
	return slicesCompact(ips)
}

func slicesCompact(values []string) []string {
	if len(values) < 2 {
		return values
	}
	result := values[:1]
	for _, value := range values[1:] {
		if value != result[len(result)-1] {
			result = append(result, value)
		}
	}
	return result
}

func normalizeClientIP(value string) string {
	value = strings.TrimSpace(value)
	if host, _, err := net.SplitHostPort(value); err == nil {
		value = host
	}
	ip := net.ParseIP(strings.Trim(value, "[]"))
	if ip == nil {
		return ""
	}
	return ip.String()
}

func (r *UserIPConnectionRegistry) Update(users []ProtocolUser) {
	nextPolicies := make(map[int]userIPPolicy, len(users))
	for _, user := range users {
		if user.ID <= 0 || !user.Enabled {
			continue
		}
		policy := userIPPolicy{limit: user.MaxConnections, banned: make(map[string]struct{}, len(user.DisconnectIP))}
		for _, rawIP := range user.DisconnectIP {
			if ip := normalizeClientIP(rawIP); ip != "" {
				policy.banned[ip] = struct{}{}
			}
		}
		nextPolicies[user.ID] = policy
	}
	var closeSessions []func()
	r.mu.Lock()
	for userID, connections := range r.active {
		policy, exists := nextPolicies[userID]
		for ip, sessions := range connections {
			_, banned := policy.banned[ip]
			if !exists || banned {
				for _, closeSession := range sessions {
					closeSessions = append(closeSessions, closeSession)
				}
				delete(connections, ip)
			}
		}
		if len(connections) == 0 {
			delete(r.active, userID)
		}
	}
	for userID, packets := range r.packets {
		policy, exists := nextPolicies[userID]
		if !exists {
			delete(r.packets, userID)
			continue
		}
		now := time.Now()
		for ip, seen := range packets {
			if _, banned := policy.banned[ip]; banned || now.Sub(seen) >= udpIPIdleTimeout {
				delete(packets, ip)
			}
		}
		if len(packets) == 0 {
			delete(r.packets, userID)
		}
	}
	r.policies = nextPolicies
	r.mu.Unlock()
	for _, closeSession := range closeSessions {
		closeSession()
	}
}

func (r *UserIPConnectionRegistry) Register(userID int, rawIP string, closeSession func()) (func(), error) {
	ip := normalizeClientIP(rawIP)
	if userID <= 0 || ip == "" || closeSession == nil {
		return nil, fmt.Errorf("invalid user IP connection registration")
	}
	r.mu.Lock()
	policy, exists := r.policies[userID]
	if !exists {
		r.mu.Unlock()
		return nil, fmt.Errorf("IP policy is unavailable for user_id=%d", userID)
	}
	if _, banned := policy.banned[ip]; banned {
		r.mu.Unlock()
		return nil, fmt.Errorf("client IP is blocked for user_id=%d", userID)
	}
	count := r.activeIPCount(userID, time.Now())
	connections := r.active[userID]
	_, packetOnline := r.packets[userID][ip]
	if _, alreadyOnline := connections[ip]; !alreadyOnline && !packetOnline && policy.limit > 0 && count >= policy.limit {
		r.mu.Unlock()
		return nil, fmt.Errorf("user IP limit reached for user_id=%d", userID)
	}
	if connections == nil {
		connections = make(map[string]map[uint64]func())
		r.active[userID] = connections
	}
	if connections[ip] == nil {
		connections[ip] = make(map[uint64]func())
	}
	r.nextID++
	id := r.nextID
	connections[ip][id] = closeSession
	r.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			r.release(userID, ip, id)
		})
	}, nil
}

func (r *UserIPConnectionRegistry) release(userID int, ip string, id uint64) {
	r.mu.Lock()
	if sessions := r.active[userID][ip]; sessions != nil {
		delete(sessions, id)
		if len(sessions) == 0 {
			delete(r.active[userID], ip)
		}
	}
	if len(r.active[userID]) == 0 {
		delete(r.active, userID)
	}
	r.mu.Unlock()
}

func (r *UserIPConnectionRegistry) ActiveIPs(userID int) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.activeIPCount(userID, time.Now())
}

const udpIPIdleTimeout = 2 * time.Minute

func (r *UserIPConnectionRegistry) activeIPCount(userID int, now time.Time) int {
	count := len(r.active[userID])
	for ip, lastSeen := range r.packets[userID] {
		if now.Sub(lastSeen) >= udpIPIdleTimeout {
			delete(r.packets[userID], ip)
			continue
		}
		if len(r.active[userID][ip]) == 0 {
			count++
		}
	}
	return count
}

// AllowPacketReply checks the existing IP admission without extending its lifetime.
func (r *UserIPConnectionRegistry) AllowPacketReply(userID int, rawIP string) bool {
	ip := normalizeClientIP(rawIP)
	r.mu.Lock()
	defer r.mu.Unlock()
	seen, exists := r.packets[userID][ip]
	return exists && time.Since(seen) < udpIPIdleTimeout
}

func (r *UserIPConnectionRegistry) AllowPacket(userID int, rawIP string) bool {
	ip := normalizeClientIP(rawIP)
	if userID <= 0 || ip == "" {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	policy, exists := r.policies[userID]
	if !exists {
		return false
	}
	if _, banned := policy.banned[ip]; banned {
		return false
	}
	now := time.Now()
	count := r.activeIPCount(userID, now)
	active := r.active[userID]
	packets := r.packets[userID]
	if _, exists := active[ip]; !exists {
		if _, exists := packets[ip]; !exists && policy.limit > 0 && count >= policy.limit {
			return false
		}
	}
	if packets == nil {
		packets = make(map[string]time.Time)
		r.packets[userID] = packets
	}
	packets[ip] = now
	return true
}
