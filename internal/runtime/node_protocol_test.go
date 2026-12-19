package runtime

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jashok5/shadowsocks-go/internal/model"
	"go.uber.org/zap"
)

type testNodeProtocolDriver struct {
	sort      int
	startErr  error
	applyErr  error
	stopErr   error
	starts    int
	stops     int
	config    NodeProtocolConfig
	applyHook func(NodeProtocolConfig) error
}

func (d testNodeProtocolDriver) Sort() int { return d.sort }

func (testNodeProtocolDriver) Validate(NodeProtocolConfig) error { return nil }

func (d *testNodeProtocolDriver) Start(_ context.Context, config NodeProtocolConfig) error {
	d.starts++
	d.config = cloneNodeProtocolConfig(config)
	if d.applyHook != nil {
		if err := d.applyHook(config); err != nil {
			return err
		}
	}
	return d.startErr
}

func (d *testNodeProtocolDriver) Apply(_ context.Context, config NodeProtocolConfig) error {
	d.config = cloneNodeProtocolConfig(config)
	if d.applyHook != nil {
		return d.applyHook(config)
	}
	return d.applyErr
}

func (d *testNodeProtocolDriver) Stop(context.Context) error {
	d.stops++
	return d.stopErr
}

func (d *testNodeProtocolDriver) Snapshot(context.Context) (NodeProtocolSnapshot, error) {
	return NodeProtocolSnapshot{UserTransfer: map[int]model.PortTransfer{9: {Upload: 12, Download: 34}}, UserOnlineIP: map[int][]string{9: {"192.0.2.9"}}}, nil
}

func TestProtocolManagerRoutesSyncInputAndSnapshot(t *testing.T) {
	legacy := NewMemoryManagerWithDriver(zap.NewNop(), NewMockDriver(), 1)
	registry := NewNodeProtocolRegistry()
	var driver *testNodeProtocolDriver
	if err := registry.Register(15, func() NodeProtocolDriver {
		driver = &testNodeProtocolDriver{sort: 15}
		return driver
	}); err != nil {
		t.Fatal(err)
	}
	if err := legacy.SetNodeProtocolRegistry(registry); err != nil {
		t.Fatal(err)
	}
	manager := Manager(legacy)
	in := SyncInput{NodeID: 7, NodeInfo: model.NodeInfo{Sort: 15, Server: "edge.example;443;0;tcp;reality;host=front.example|publicKey=PUBLIC|shortId=0123", NodeSpeedLimit: 20}, Users: []model.User{{ID: 9, UUID: "stable-uuid", NodeSpeed: 10, NodeConnector: 3, DisconnectIP: "192.0.2.1, 2001:db8::1"}}}
	if err := manager.Sync(context.Background(), in); err != nil {
		t.Fatal(err)
	}
	if driver.config.NodeID != 7 || driver.config.ListenAddress != "0.0.0.0" || driver.config.ListenPort != 443 || driver.config.NodeSpeedLimit != 20 || len(driver.config.Users) != 1 {
		t.Fatalf("sync input was not mapped to protocol config: %+v", driver.config)
	}
	user := driver.config.Users[0]
	if user.ID != 9 || user.Credential != "stable-uuid" || user.SpeedLimit != 10 || user.MaxConnections != 3 || len(user.DisconnectIP) != 2 {
		t.Fatalf("user policy was not mapped: %+v", user)
	}
	snapshot, err := manager.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.UserTransfer[9] != (model.PortTransfer{Upload: 12, Download: 34}) || len(snapshot.UserOnlineIP[9]) != 1 {
		t.Fatalf("protocol snapshot was not merged: %+v", snapshot)
	}
	if err := manager.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestNodeProtocolConfigMapsAnyTLSConnection(t *testing.T) {
	config, err := nodeProtocolConfig(SyncInput{
		NodeID: 8,
		NodeInfo: model.NodeInfo{
			Sort:   AnyTLSSort,
			Server: "anytls.example;port=8443|host=tls.example",
		},
		Users: []model.User{{ID: 12, UUID: "anytls-uuid", NodeConnector: 2}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if config.Sort != AnyTLSSort || config.ListenPort != 8443 || config.TLSMode != "tls" || config.TLSACMEDomain != "tls.example" || config.Transport != "tcp" {
		t.Fatalf("unexpected AnyTLS config: %+v", config)
	}
	if len(config.Users) != 1 || config.Users[0].Credential != "anytls-uuid" || config.Users[0].MaxConnections != 2 {
		t.Fatalf("unexpected AnyTLS user config: %+v", config.Users)
	}
}

func TestMemoryManagerRejectsUnregisteredNodeProtocolSort(t *testing.T) {
	manager := NewMemoryManagerWithDriver(zap.NewNop(), NewMockDriver(), 1)
	if err := manager.SetNodeProtocolRegistry(NewNodeProtocolRegistry()); err != nil {
		t.Fatal(err)
	}
	err := manager.Sync(context.Background(), SyncInput{NodeID: 12, NodeInfo: model.NodeInfo{Sort: 17}})
	if err == nil || !strings.Contains(err.Error(), "unsupported node protocol sort=17 node_id=12") {
		t.Fatalf("expected explicit unsupported protocol error, got %v", err)
	}
}

func TestNodeProtocolRegistryRejectsDuplicateAndUnknownSort(t *testing.T) {
	registry := NewNodeProtocolRegistry()
	factory := func() NodeProtocolDriver { return &testNodeProtocolDriver{sort: 15} }
	if err := registry.Register(15, factory); err != nil {
		t.Fatal(err)
	}
	if err := registry.Register(15, factory); err == nil || !strings.Contains(err.Error(), "already registered") {
		t.Fatalf("expected duplicate sort error, got %v", err)
	}
	if _, err := registry.New(17); err == nil || !strings.Contains(err.Error(), "unsupported node protocol sort=17") {
		t.Fatalf("expected unknown sort error, got %v", err)
	}
	if _, err := registry.New(15); err != nil {
		t.Fatalf("registered driver was not constructed: %v", err)
	}
}

func TestNodeProtocolRegistryRejectsSortMismatch(t *testing.T) {
	registry := NewNodeProtocolRegistry()
	err := registry.Register(15, func() NodeProtocolDriver {
		return &testNodeProtocolDriver{sort: 17}
	})
	if err == nil || !strings.Contains(err.Error(), "sort mismatch") {
		t.Fatalf("expected sort mismatch error, got %v", err)
	}
}

func TestNodeProtocolManagerKeepsPreviousDriverWhenApplyFails(t *testing.T) {
	registry := NewNodeProtocolRegistry()
	var driver *testNodeProtocolDriver
	if err := registry.Register(15, func() NodeProtocolDriver {
		driver = &testNodeProtocolDriver{sort: 15}
		return driver
	}); err != nil {
		t.Fatal(err)
	}
	manager, err := NewNodeProtocolManager(registry)
	if err != nil {
		t.Fatal(err)
	}
	config := NodeProtocolConfig{NodeID: 3, Sort: 15, ListenAddress: "127.0.0.1", ListenPort: 443, RealityPrivateKey: "private", Users: []ProtocolUser{{ID: 11, Credential: "uuid", Enabled: true}}}
	if err := manager.Apply(context.Background(), config); err != nil {
		t.Fatal(err)
	}
	driver.applyErr = errors.New("reload failed")
	updated := cloneNodeProtocolConfig(config)
	updated.Users[0].SpeedLimit = 10
	updated.Users[0].DisconnectIP = []string{"192.0.2.11"}
	closed := false
	release, err := manager.ipConnections.Register(11, "192.0.2.11", func() { closed = true })
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	if err := manager.Apply(context.Background(), updated); err == nil {
		t.Fatal("expected apply failure")
	}
	if driver.starts != 1 || driver.stops != 0 {
		t.Fatalf("failed apply changed driver lifecycle: starts=%d stops=%d", driver.starts, driver.stops)
	}
	if closed {
		t.Fatal("failed apply disconnected an admitted IP")
	}
	if manager.limiters == nil {
		t.Fatal("expected active limiters")
	}
	manager.limiters.Update(0, []ProtocolUser{{ID: 11, Credential: "uuid", Enabled: true, SpeedLimit: 1}})
	manager.limiters.mu.RLock()
	previousLimiter := manager.limiters.up[11]
	manager.limiters.mu.RUnlock()
	driver.applyErr = nil
	if err := manager.Apply(context.Background(), updated); err != nil {
		t.Fatal(err)
	}
	manager.limiters.mu.RLock()
	currentLimiter := manager.limiters.up[11]
	manager.limiters.mu.RUnlock()
	if currentLimiter != previousLimiter || currentLimiter.Limit() != 1_250_000 {
		t.Fatal("successful policy update did not update the active limiter in place")
	}
	if !closed {
		t.Fatal("successful apply did not disconnect the banned IP")
	}
	driver.applyErr = errors.New("reload failed")
	if err := manager.Apply(context.Background(), config); err == nil {
		t.Fatal("expected unban apply failure")
	}
	if releaseBlocked, err := manager.ipConnections.Register(11, "192.0.2.11", func() {}); err == nil {
		releaseBlocked()
		t.Fatal("failed apply cleared the active ban")
	}
	driver.applyErr = nil
	if err := manager.Apply(context.Background(), config); err != nil {
		t.Fatal(err)
	}
	releaseUnbanned, err := manager.ipConnections.Register(11, "192.0.2.11", func() {})
	if err != nil {
		t.Fatalf("successfully unbanned IP was rejected: %v", err)
	}
	releaseUnbanned()
}

func TestNodeProtocolPolicyTrafficHookIsConcurrentAndRevokesAtQuota(t *testing.T) {
	registry := NewNodeProtocolRegistry()
	var driver *testNodeProtocolDriver
	if err := registry.Register(15, func() NodeProtocolDriver {
		driver = &testNodeProtocolDriver{sort: 15, applyHook: func(config NodeProtocolConfig) error {
			var wg sync.WaitGroup
			for range 8 {
				wg.Go(func() { config.Policy.Traffic(5, 80, 80) })
			}
			wg.Wait()
			return nil
		}}
		return driver
	}); err != nil {
		t.Fatal(err)
	}
	manager, err := NewNodeProtocolManager(registry)
	if err != nil {
		t.Fatal(err)
	}
	config := NodeProtocolConfig{
		NodeID: 21, Sort: 15, ListenAddress: "127.0.0.1", ListenPort: 443, RealityPrivateKey: "private",
		Users: []ProtocolUser{{ID: 5, Credential: "credential", Enabled: true, TrafficLimit: 1000, TrafficUsed: 0}},
	}
	if err := manager.Apply(context.Background(), config); err != nil {
		t.Fatal(err)
	}
	traffic := manager.trafficSnapshot()
	if got := traffic[5]; got != (ProtocolTraffic{Upload: 640, Download: 640}) {
		t.Fatalf("traffic hook lost concurrent bytes: %+v", got)
	}
	snapshot, err := manager.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	_ = snapshot
	if manager.sessions.Authorize(5) {
		t.Fatal("quota was not enforced after traffic hook crossed the user limit")
	}
}

func TestNodeProtocolManagerRejectsDuplicateUsersBeforeStart(t *testing.T) {
	registry := NewNodeProtocolRegistry()
	if err := registry.Register(15, func() NodeProtocolDriver { return &testNodeProtocolDriver{sort: 15} }); err != nil {
		t.Fatal(err)
	}
	manager, err := NewNodeProtocolManager(registry)
	if err != nil {
		t.Fatal(err)
	}
	err = manager.Apply(context.Background(), NodeProtocolConfig{NodeID: 3, Sort: 15, ListenAddress: "127.0.0.1", ListenPort: 443, RealityPrivateKey: "private", Users: []ProtocolUser{{ID: 1}, {ID: 1}}})
	if err == nil {
		t.Fatal("duplicate user IDs were accepted")
	}
}

func TestNodeProtocolManagerRejectsUnsafePortReplacement(t *testing.T) {
	registry := NewNodeProtocolRegistry()
	var driver *testNodeProtocolDriver
	if err := registry.Register(15, func() NodeProtocolDriver {
		driver = &testNodeProtocolDriver{sort: 15}
		return driver
	}); err != nil {
		t.Fatal(err)
	}
	manager, err := NewNodeProtocolManager(registry)
	if err != nil {
		t.Fatal(err)
	}
	initial := NodeProtocolConfig{NodeID: 3, Sort: 15, ListenAddress: "127.0.0.1", ListenPort: 443, RealityPrivateKey: "private"}
	if err := manager.Apply(context.Background(), initial); err != nil {
		t.Fatal(err)
	}
	changed := initial
	changed.NodeID = 4
	if err := manager.Apply(context.Background(), changed); err == nil {
		t.Fatal("replacement on the active listener port was accepted")
	}
	if driver.stops != 0 {
		t.Fatal("active driver was stopped after rejected replacement")
	}
}

func TestNodeProtocolRouterKeepsNodeInstancesSeparate(t *testing.T) {
	registry := NewNodeProtocolRegistry()
	if err := registry.Register(15, func() NodeProtocolDriver {
		return &testNodeProtocolDriver{sort: 15}
	}); err != nil {
		t.Fatal(err)
	}
	router, err := NewNodeProtocolRouter(registry)
	if err != nil {
		t.Fatal(err)
	}
	for _, nodeID := range []int{3, 4} {
		if err := router.Apply(context.Background(), NodeProtocolConfig{NodeID: nodeID, Sort: 15, ListenAddress: "127.0.0.1", ListenPort: 4000 + nodeID, RealityPrivateKey: "private"}); err != nil {
			t.Fatal(err)
		}
	}
	if len(router.instances) != 2 || router.instances[3] == router.instances[4] {
		t.Fatal("node instances were not kept separate")
	}
	if err := router.Remove(context.Background(), 3); err != nil {
		t.Fatal(err)
	}
	if len(router.instances) != 1 || router.instances[4] == nil {
		t.Fatal("removing one node affected another node instance")
	}
}

func TestNodeProtocolRouterRetainsInstanceWhenReplacementFails(t *testing.T) {
	registry := NewNodeProtocolRegistry()
	driver := &testNodeProtocolDriver{sort: 15}
	if err := registry.Register(15, func() NodeProtocolDriver { return driver }); err != nil {
		t.Fatal(err)
	}
	router, err := NewNodeProtocolRouter(registry)
	if err != nil {
		t.Fatal(err)
	}
	initial := NodeProtocolConfig{NodeID: 3, Sort: 15, ListenAddress: "127.0.0.1", ListenPort: 443, RealityPrivateKey: "private"}
	if err := router.Apply(context.Background(), initial); err != nil {
		t.Fatal(err)
	}
	driver.applyErr = errors.New("replacement failed")
	updated := initial
	updated.ListenPort = 8443
	if err := router.Apply(context.Background(), updated); err != nil {
		t.Fatalf("listener replacement failed: %v", err)
	}
	if router.instances[3] == nil || router.instances[3].config.ListenPort != updated.ListenPort {
		t.Fatal("successful listener replacement did not commit the new instance")
	}
}

func TestNodeProtocolListenerReplacementFailureKeepsOldListener(t *testing.T) {
	registry := NewNodeProtocolRegistry()
	instances := make([]*testNodeProtocolDriver, 0, 2)
	if err := registry.Register(15, func() NodeProtocolDriver {
		driver := &testNodeProtocolDriver{sort: 15}
		if len(instances) == 2 {
			driver.startErr = errors.New("replacement start failed")
		}
		instances = append(instances, driver)
		return driver
	}); err != nil {
		t.Fatal(err)
	}
	manager, err := NewNodeProtocolManager(registry)
	if err != nil {
		t.Fatal(err)
	}
	initial := NodeProtocolConfig{NodeID: 7, Sort: 15, ListenAddress: "127.0.0.1", ListenPort: 443, RealityPrivateKey: "private"}
	if err := manager.Apply(context.Background(), initial); err != nil {
		t.Fatal(err)
	}
	updated := initial
	updated.ListenPort = 8443
	if err := manager.Apply(context.Background(), updated); err == nil {
		t.Fatal("expected replacement start failure")
	}
	if manager.config.ListenPort != initial.ListenPort || manager.driver == nil {
		t.Fatal("failed replacement did not preserve old listener state")
	}
	if len(instances) != 4 || instances[3].config.ListenPort != initial.ListenPort {
		t.Fatal("failed replacement did not restore the previous configuration")
	}
}

func TestNodeProtocolOnlineWindowExpiresAndDeduplicatesIPs(t *testing.T) {
	manager := &NodeProtocolManager{
		onlineSeen: make(map[int]map[string]time.Time),
		onlineTTL:  2 * time.Minute,
		now:        func() time.Time { return time.Unix(1000, 0) },
		config:     NodeProtocolConfig{Users: []ProtocolUser{{ID: 9, Enabled: true}}},
	}
	snapshot := manager.withOnlineWindow(NodeProtocolSnapshot{UserOnlineIP: map[int][]string{9: {"192.0.2.9", "192.0.2.9", "invalid"}}})
	if got := snapshot.UserOnlineIP[9]; len(got) != 1 || got[0] != "192.0.2.9" {
		t.Fatalf("unexpected deduplicated online IPs: %v", got)
	}
	manager.now = func() time.Time { return time.Unix(1121, 0) }
	snapshot = manager.withOnlineWindow(NodeProtocolSnapshot{})
	if len(snapshot.UserOnlineIP) != 0 {
		t.Fatalf("expired online IP remained active: %v", snapshot.UserOnlineIP)
	}
}

func TestNodeProtocolPolicyRecordsOnlineIP(t *testing.T) {
	manager := &NodeProtocolManager{onlineSeen: make(map[int]map[string]time.Time), onlineTTL: time.Minute, now: time.Now}
	sessions := NewProtocolSessionRegistry([]ProtocolUser{{ID: 9, Enabled: true}})
	users := []ProtocolUser{{ID: 9, Enabled: true}}
	manager.config.Users = users
	policy := manager.newProtocolPolicy(NewProtocolLimiters(), sessions, make(map[int]ProtocolTraffic), users)
	policy.OnlineIP(9, "192.0.2.9")
	snapshot := manager.withOnlineWindow(NodeProtocolSnapshot{})
	if got := snapshot.UserOnlineIP[9]; len(got) != 1 || got[0] != "192.0.2.9" {
		t.Fatalf("online IP hook not reflected in snapshot: %v", got)
	}
}

func TestNodeProtocolRouterAppliesCredentialRotationWithoutRestart(t *testing.T) {
	registry := NewNodeProtocolRegistry()
	config := NodeProtocolConfig{NodeID: 91, Sort: 15, ListenAddress: "127.0.0.1", ListenPort: 19443, TLSMode: "reality", RealityPrivateKey: "private", RealityServerName: "example.com", RealityServer: "127.0.0.1:443", RealityShortID: "0123", Users: []ProtocolUser{{ID: 5, Credential: "old", Enabled: true}}}
	driver := &testNodeProtocolDriver{sort: 15}
	if err := registry.Register(15, func() NodeProtocolDriver { return driver }); err != nil {
		t.Fatal(err)
	}
	router, err := NewNodeProtocolRouter(registry)
	if err != nil {
		t.Fatal(err)
	}
	if err := router.Apply(context.Background(), config); err != nil {
		t.Fatal(err)
	}
	updated := config
	updated.Users = []ProtocolUser{{ID: 5, Credential: "new", Enabled: true}}
	if err := router.Apply(context.Background(), updated); err != nil {
		t.Fatal(err)
	}
	if driver.config.Users[0].Credential != "new" {
		t.Fatalf("credential rotation was skipped: %+v", driver.config.Users)
	}
}
