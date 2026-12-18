package runtime

import (
	"context"
	"io"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

type hysteriaSession struct {
	mu        sync.Mutex
	closed    atomic.Bool
	releases  []func()
	ctx       context.Context
	cancel    context.CancelFunc
	resources map[uint64]io.Closer
	nextID    uint64
	remoteIP  string
}

func (s *hysteriaSession) track(resource io.Closer) (func(), bool) {
	s.mu.Lock()
	if s.closed.Load() {
		s.mu.Unlock()
		_ = resource.Close()
		return nil, false
	}
	if s.resources == nil {
		s.resources = make(map[uint64]io.Closer)
	}
	s.nextID++
	id := s.nextID
	s.resources[id] = resource
	s.mu.Unlock()
	return func() {
		s.mu.Lock()
		if s.resources != nil {
			delete(s.resources, id)
		}
		s.mu.Unlock()
	}, true
}

func (s *hysteriaSession) authorized() bool {
	return !s.closed.Load() && s.ctx.Err() == nil
}

func (s *hysteriaSession) addRelease(release func()) {
	s.mu.Lock()
	if s.closed.Load() {
		s.mu.Unlock()
		release()
		return
	}
	s.releases = append(s.releases, release)
	s.mu.Unlock()
}

func (s *hysteriaSession) close() {
	s.release()
}

func (s *hysteriaSession) release() {
	s.mu.Lock()
	if s.closed.Swap(true) {
		s.mu.Unlock()
		return
	}
	releases := s.releases
	s.releases = nil
	resources := s.resources
	s.resources = nil
	s.mu.Unlock()
	if s.cancel != nil {
		s.cancel()
	}
	for _, resource := range resources {
		_ = resource.Close()
	}
	for _, release := range releases {
		release()
	}
}

func (d *Hysteria2Driver) findSession(authID string) *hysteriaSession {
	userText, sessionText, _ := strings.Cut(authID, ":")
	userID, _ := strconv.Atoi(userText)
	sessionID, _ := strconv.ParseUint(sessionText, 10, 64)
	d.sessionMu.Lock()
	defer d.sessionMu.Unlock()
	return d.sessions[userID][sessionID]
}
