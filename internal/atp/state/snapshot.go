package state

import (
	"sync"
	"sync/atomic"
	"time"
)

type UserPolicy struct {
	UserID         int32
	Token          string
	Password       string
	NodeSpeedLimit float64
	NodeConnector  int
	DisconnectIP   string
}

type NodeInfo struct {
	NodeGroup      int     `json:"node_group"`
	NodeClass      int     `json:"node_class"`
	NodeSpeedlimit float64 `json:"node_speedlimit"`
	TrafficRate    float64 `json:"traffic_rate"`
	Sort           int     `json:"sort"`
	Server         string  `json:"server"`
}

type Snapshot struct {
	// AuthVersions change when credentials change, including delete/re-add.
	AuthVersions map[int32]uint64
	Node         NodeInfo
	UsersByID    map[int32]UserPolicy
	UsersByToken map[string][]UserPolicy
	UsersByPwd   map[string][]UserPolicy
	UpdatedAt    time.Time
}

type Store struct {
	v           atomic.Value
	mu          sync.Mutex
	authVersion uint64
}

func NewStore() *Store {
	s := &Store{}
	s.v.Store(Snapshot{UsersByID: map[int32]UserPolicy{}, UsersByToken: map[string][]UserPolicy{}, UsersByPwd: map[string][]UserPolicy{}, UpdatedAt: time.Now()})
	return s
}

func (s *Store) Load() Snapshot {
	return s.v.Load().(Snapshot)
}

func (s *Store) Update(next Snapshot) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if next.UsersByID == nil {
		next.UsersByID = map[int32]UserPolicy{}
	}
	if next.UsersByToken == nil {
		next.UsersByToken = map[string][]UserPolicy{}
	}
	if next.UsersByPwd == nil {
		next.UsersByPwd = map[string][]UserPolicy{}
	}
	if next.UpdatedAt.IsZero() {
		next.UpdatedAt = time.Now()
	}
	previous := s.Load()
	next.AuthVersions = make(map[int32]uint64, len(next.UsersByID))
	for id, user := range next.UsersByID {
		old, exists := previous.UsersByID[id]
		version := previous.AuthVersions[id]
		if !exists || version == 0 || old.Password != user.Password || old.Token != user.Token || previous.Node.Server != next.Node.Server {
			s.authVersion++
			version = s.authVersion
		}
		next.AuthVersions[id] = version
	}
	s.v.Store(next)
}
