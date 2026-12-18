package runtime

import (
	"context"
	"fmt"
	"math"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/time/rate"
)

type ProtocolLimiters struct {
	mu       sync.RWMutex
	nodeMbps float64
	users    map[int]float64
	up       map[int]*rate.Limiter
	down     map[int]*rate.Limiter
}

type ProtocolTraffic struct {
	Upload   int64
	Download int64
}

type ProtocolPolicy struct {
	Limiters      *ProtocolLimiters
	Sessions      *ProtocolSessionRegistry
	IPConnections *UserIPConnectionRegistry
	Traffic       func(int, int64, int64)
	OnlineIP      func(int, string)
}

func NewProtocolLimiters() *ProtocolLimiters {
	return &ProtocolLimiters{
		users: make(map[int]float64),
		up:    make(map[int]*rate.Limiter),
		down:  make(map[int]*rate.Limiter),
	}
}

func (l *ProtocolLimiters) Clone() *ProtocolLimiters {
	clone := NewProtocolLimiters()
	l.mu.RLock()
	clone.nodeMbps = l.nodeMbps
	for userID, limit := range l.users {
		clone.users[userID] = limit
		clone.up[userID] = l.up[userID]
		clone.down[userID] = l.down[userID]
	}
	l.mu.RUnlock()
	return clone
}

func (l *ProtocolLimiters) Update(nodeMbps float64, users []ProtocolUser) {
	if nodeMbps < 0 || math.IsNaN(nodeMbps) || math.IsInf(nodeMbps, 0) {
		nodeMbps = 0
	}
	userLimits := make(map[int]float64, len(users))
	for _, user := range users {
		if user.Enabled && user.ID > 0 {
			userLimits[user.ID] = user.SpeedLimit
		}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.nodeMbps = nodeMbps
	for userID := range l.users {
		if _, exists := userLimits[userID]; !exists {
			delete(l.up, userID)
			delete(l.down, userID)
			delete(l.users, userID)
		}
	}
	for userID, userLimit := range userLimits {
		l.users[userID] = userLimit
		effective := resolveSpeedLimit(nodeMbps, userLimit)
		l.up[userID] = updateRateLimiter(l.up[userID], effective)
		l.down[userID] = updateRateLimiter(l.down[userID], effective)
	}
}

func (l *ProtocolLimiters) RemoveUser(userID int) {
	l.mu.Lock()
	delete(l.users, userID)
	delete(l.up, userID)
	delete(l.down, userID)
	l.mu.Unlock()
}

func (l *ProtocolLimiters) Authorize(userID int) bool {
	l.mu.RLock()
	defer l.mu.RUnlock()
	_, exists := l.users[userID]
	return exists
}

func (l *ProtocolLimiters) WaitUpload(ctx context.Context, userID, bytes int) error {
	return l.wait(ctx, true, userID, bytes)
}

func (l *ProtocolLimiters) WaitDownload(ctx context.Context, userID, bytes int) error {
	return l.wait(ctx, false, userID, bytes)
}

func (l *ProtocolLimiters) wait(ctx context.Context, upload bool, userID, bytes int) error {
	if bytes <= 0 {
		return nil
	}
	l.mu.RLock()
	var limiter *rate.Limiter
	if upload {
		limiter = l.up[userID]
	} else {
		limiter = l.down[userID]
	}
	l.mu.RUnlock()
	if limiter == nil {
		return ctx.Err()
	}
	for bytes > 0 {
		chunk := min(bytes, limiter.Burst())
		if err := limiter.WaitN(ctx, chunk); err != nil {
			if chunk > limiter.Burst() && ctx.Err() == nil {
				continue
			}
			return fmt.Errorf("protocol user %d rate limit: %w", userID, err)
		}
		bytes -= chunk
	}
	return nil
}

func updateRateLimiter(limiter *rate.Limiter, mbps float64) *rate.Limiter {
	if mbps <= 0 {
		return nil
	}
	bytesPerSecond := mbps * 1_000_000 / 8
	if bytesPerSecond <= 0 || math.IsNaN(bytesPerSecond) || math.IsInf(bytesPerSecond, 0) {
		return nil
	}
	burst := int(min(math.Max(1024, bytesPerSecond), float64(8*1024*1024)))
	now := time.Now()
	if limiter == nil {
		return rate.NewLimiter(rate.Limit(bytesPerSecond), burst)
	}
	limiter.SetLimitAt(now, rate.Limit(bytesPerSecond))
	limiter.SetBurstAt(now, burst)
	return limiter
}

type ProtocolSessionRegistry struct {
	mu       sync.Mutex
	policies map[int]ProtocolUser
	sessions map[int]map[uint64]func()
	closed   map[int]map[uint64]bool
	nextID   atomic.Uint64
}

func NewProtocolSessionRegistry(users []ProtocolUser) *ProtocolSessionRegistry {
	registry := &ProtocolSessionRegistry{policies: make(map[int]ProtocolUser), sessions: make(map[int]map[uint64]func()), closed: make(map[int]map[uint64]bool)}
	registry.Update(users)
	return registry
}

func (r *ProtocolSessionRegistry) Update(users []ProtocolUser) {
	policies := make(map[int]ProtocolUser, len(users))
	for _, user := range users {
		if user.ID > 0 {
			policies[user.ID] = user
		}
	}
	var closeSessions []func()
	r.mu.Lock()
	previous := r.policies
	r.policies = policies
	for userID, sessions := range r.sessions {
		policy, enabled := policies[userID]
		oldPolicy, existed := previous[userID]
		if !enabled || !policy.Enabled || (existed && oldPolicy.Credential != policy.Credential) {
			for _, closeSession := range sessions {
				closeSessions = append(closeSessions, closeSession)
			}
			delete(r.sessions, userID)
			delete(r.closed, userID)
			continue
		}
	}
	r.mu.Unlock()
	for _, closeSession := range closeSessions {
		closeSession()
	}
}

func (r *ProtocolSessionRegistry) Register(userID int, closeSession func()) (func(), error) {
	if closeSession == nil {
		return nil, fmt.Errorf("protocol session close callback is nil")
	}
	r.mu.Lock()
	policy, exists := r.policies[userID]
	if !exists || !policy.Enabled {
		r.mu.Unlock()
		return nil, fmt.Errorf("protocol user is disabled: user_id=%d", userID)
	}
	if r.sessions[userID] == nil {
		r.sessions[userID] = make(map[uint64]func())
	}
	sessionID := r.nextID.Add(1)
	r.sessions[userID][sessionID] = closeSession
	if r.closed[userID] == nil {
		r.closed[userID] = make(map[uint64]bool)
	}
	r.closed[userID][sessionID] = false
	r.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			r.mu.Lock()
			delete(r.sessions[userID], sessionID)
			delete(r.closed[userID], sessionID)
			if len(r.sessions[userID]) == 0 {
				delete(r.sessions, userID)
			}
			r.mu.Unlock()
		})
	}, nil
}

func (r *ProtocolSessionRegistry) SetTraffic(userID int, used int64) {
	if used < 0 {
		used = int64(^uint64(0) >> 1)
	}
	var closeSessions []func()
	r.mu.Lock()
	policy, exists := r.policies[userID]
	if exists && policy.TrafficLimit > 0 {
		policy.TrafficUsed = used
		if used >= policy.TrafficLimit {
			policy.Enabled = false
			r.policies[userID] = policy
			for sessionID, closeSession := range r.sessions[userID] {
				if !r.closed[userID][sessionID] {
					r.closed[userID][sessionID] = true
					closeSessions = append(closeSessions, closeSession)
				}
			}
		}
	}
	r.mu.Unlock()
	for _, closeSession := range closeSessions {
		closeSession()
	}
}

func (r *ProtocolSessionRegistry) Authorize(userID int) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	policy, exists := r.policies[userID]
	return exists && policy.Enabled
}

func (r *ProtocolSessionRegistry) Active(userID int) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.sessions[userID])
}

func (r *ProtocolSessionRegistry) MaxConnections(userID int) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.policies[userID].MaxConnections
}
