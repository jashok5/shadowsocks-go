package runtime

import (
	"context"
	"testing"

	"github.com/jashok5/shadowsocks-go/internal/model"
	"go.uber.org/zap"
)

func TestSSSSRDriverRoutesBySharedUserProtocol(t *testing.T) {
	driver := NewSSSSRDriver(zap.NewNop(), DriverTuning{})
	ctx := context.Background()
	if err := driver.Start(ctx, PortConfig{Port: 19001, Password: "ss", Method: "aes-256-gcm", Protocol: "origin"}); err != nil {
		t.Fatalf("start SS port: %v", err)
	}
	if err := driver.Start(ctx, PortConfig{Port: 19002, Password: "ssr", Method: "chacha20-ietf", Protocol: "auth_aes128_md5"}); err != nil {
		t.Fatalf("start SSR port: %v", err)
	}
	if _, ok := driver.ss.ports[19001]; !ok {
		t.Fatal("origin protocol port was not routed to SS")
	}
	if _, ok := driver.ssr.servers[19002]; !ok {
		t.Fatal("SSR protocol port was not routed to SSR")
	}
	if err := driver.Close(ctx); err != nil {
		t.Fatalf("close drivers: %v", err)
	}
}

func TestSSSSRDriverMovesPortWhenProtocolChanges(t *testing.T) {
	driver := NewSSSSRDriver(zap.NewNop(), DriverTuning{})
	ctx := context.Background()
	if err := driver.Start(ctx, PortConfig{Port: 19003, Password: "p", Method: "aes-256-gcm", Protocol: "origin"}); err != nil {
		t.Fatal(err)
	}
	if err := driver.Reload(ctx, PortConfig{Port: 19003, Password: "p", Method: "chacha20-ietf", Protocol: "auth_aes128_md5"}); err != nil {
		t.Fatalf("reload as SSR: %v", err)
	}
	if _, ok := driver.ss.ports[19003]; ok {
		t.Fatal("port remained in SS after protocol changed")
	}
	if _, ok := driver.ssr.servers[19003]; !ok {
		t.Fatal("port was not moved to SSR after protocol changed")
	}
	if err := driver.Close(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestMergeDriverSnapshotsAddsProtocolStatistics(t *testing.T) {
	merged := mergeDriverSnapshots(
		DriverSnapshot{Transfer: map[int]model.PortTransfer{1: {Upload: 2}}, OnlineIP: map[int][]string{1: {"192.0.2.1"}}},
		DriverSnapshot{Transfer: map[int]model.PortTransfer{2: {Download: 3}}, Detect: map[int][]int{2: {9}}},
	)
	if merged.Transfer[1].Upload != 2 || merged.Transfer[2].Download != 3 || merged.Detect[2][0] != 9 {
		t.Fatalf("unexpected merged snapshot: %#v", merged)
	}
}
