package runtime

import (
	"context"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/jashok5/shadowsocks-go/internal/protocol/ss/core"
	"github.com/jashok5/shadowsocks-go/internal/protocol/ss/socks"
	"go.uber.org/zap"
)

func TestSSSharedPortAuthenticatesSeparateUsers(t *testing.T) {
	if address := os.Getenv("NODE_GO_TEST_SS_ADDRESS"); address != "" {
		exerciseSSSharedPort(t, address, os.Getenv("NODE_GO_TEST_SS_TCP_TARGET"), os.Getenv("NODE_GO_TEST_SS_UDP_TARGET"))
		return
	}
	ctx := context.Background()
	driver := NewSSDriver(zap.NewNop())
	port := freePort(t)
	first := ProtocolUser{ID: 10, Enabled: true, MaxConnections: 1}
	second := ProtocolUser{ID: 20, Enabled: true, MaxConnections: 1}
	registry := NewUserIPConnectionRegistry()
	registry.Update([]ProtocolUser{first, second})
	config := PortConfig{Port: port, Method: "aes-128-gcm", IsMultiUser: true,
		Users: map[int]string{10: "first-password", 20: "second-password"}, IPConnections: registry}
	if err := driver.Start(ctx, config); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = driver.Close(ctx) })
	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	tcpTarget := startHysteriaTCPEcho(t)
	udpTarget := startHysteriaUDPEcho(t)
	// Client and server need separate process-wide Shadowsocks salt filters.
	clientCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	client := exec.CommandContext(clientCtx, os.Args[0], "-test.run=^TestSSSharedPortAuthenticatesSeparateUsers$")
	client.Env = append(os.Environ(), "NODE_GO_TEST_SS_ADDRESS="+address,
		"NODE_GO_TEST_SS_TCP_TARGET="+tcpTarget, "NODE_GO_TEST_SS_UDP_TARGET="+udpTarget)
	if output, err := client.CombinedOutput(); err != nil {
		t.Fatalf("SS client: %v\n%s", err, output)
	}
	for _, userID := range []int{10, 20} {
		if got := registry.ActiveIPs(userID); got != 1 {
			t.Fatalf("user %d has %d active IPs, want 1", userID, got)
		}
	}
}

func exerciseSSSharedPort(t *testing.T, address, tcpTarget, udpTarget string) {
	t.Helper()
	udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	serverAddr, err := net.ResolveUDPAddr("udp4", address)
	if err != nil {
		t.Fatal(err)
	}
	for _, password := range []string{"first-password", "second-password"} {
		cipher, err := core.PickCipher("aes-128-gcm", nil, password)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := net.DialTimeout("tcp", address, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer raw.Close()
		_ = raw.SetDeadline(time.Now().Add(2 * time.Second))
		stream := cipher.StreamConn(raw)
		if _, err := stream.Write(append(socks.ParseAddr(tcpTarget), 't')); err != nil {
			t.Fatal(err)
		}
		var response [128]byte
		if _, err := io.ReadFull(stream, response[:1]); err != nil || response[0] != 't' {
			t.Fatalf("TCP echo for %s: %v", password, err)
		}
		// Both users send from the same UDP endpoint to the same destination.
		packet := cipher.PacketConn(udp)
		_ = packet.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := packet.WriteTo(append(socks.ParseAddr(udpTarget), 'u'), serverAddr); err != nil {
			t.Fatal(err)
		}
		size, _, err := packet.ReadFrom(response[:])
		if err != nil || size == 0 || response[size-1] != 'u' {
			t.Fatalf("UDP echo for %s: %v", password, err)
		}
	}
}

func TestSSDriverLifecycle(t *testing.T) {
	d := NewSSDriver(zap.NewNop())
	port := freePort(t)
	cfg := PortConfig{Port: port, UserID: 1001, Method: "aes-256-gcm", Password: "pass-1", Protocol: "origin", Obfs: "plain"}

	if err := d.Start(context.Background(), cfg); err != nil {
		t.Fatalf("start failed: %v", err)
	}
	if err := d.Start(context.Background(), cfg); err == nil {
		t.Fatalf("duplicate start should fail")
	}

	reload := cfg
	reload.Method = "chacha20-ietf-poly1305"
	if err := d.Reload(context.Background(), reload); err != nil {
		t.Fatalf("reload failed: %v", err)
	}

	d.AddTraffic(port, 100, 200)
	d.AddOnlineIP(port, "1.1.1.1")
	d.AddDetectRule(port, 10)

	snap, err := d.Snapshot(context.Background())
	if err != nil {
		t.Fatalf("snapshot failed: %v", err)
	}
	if tr, ok := snap.Transfer[port]; !ok || tr.Upload != 100 || tr.Download != 200 {
		t.Fatalf("unexpected transfer snapshot: %#v", snap.Transfer)
	}
	if len(snap.OnlineIP[port]) != 1 {
		t.Fatalf("unexpected online ip snapshot: %#v", snap.OnlineIP)
	}
	if snap.OnlineIP[port][0] != "1.1.1.1" {
		t.Fatalf("unexpected online ip value: %#v", snap.OnlineIP[port])
	}
	if len(snap.Detect[port]) != 1 {
		t.Fatalf("unexpected detect snapshot: %#v", snap.Detect)
	}
	if snap.Detect[port][0] != 10 {
		t.Fatalf("unexpected detect value: %#v", snap.Detect[port])
	}

	if err := d.Stop(context.Background(), port); err != nil {
		t.Fatalf("stop failed: %v", err)
	}
	if err := d.Close(context.Background()); err != nil {
		t.Fatalf("close failed: %v", err)
	}
}

func TestSSDriverStopWaitsForRejectedHandshakeWorker(t *testing.T) {
	d := NewSSDriver(zap.NewNop())
	port := freePort(t)
	if err := d.Start(context.Background(), PortConfig{Port: port, UserID: 42, Method: "aes-128-gcm", Password: "pass-2"}); err != nil {
		t.Fatalf("start failed: %v", err)
	}
	conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatalf("dial listener: %v", err)
	}
	defer conn.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := d.Stop(ctx, port); err != nil {
		t.Fatalf("stop failed with an unfinished handshake: %v", err)
	}
}

func TestSSDriverConcurrentTraffic(t *testing.T) {
	d := NewSSDriver(zap.NewNop())
	port := freePort(t)
	if err := d.Start(context.Background(), PortConfig{Port: port, UserID: 42, Method: "aes-128-gcm", Password: "pass-2"}); err != nil {
		t.Fatalf("start failed: %v", err)
	}

	const workers = 16
	const loops = 1000
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			for range loops {
				d.AddTraffic(port, 1, 2)
			}
		})
	}
	wg.Wait()

	snap, err := d.Snapshot(context.Background())
	if err != nil {
		t.Fatalf("snapshot failed: %v", err)
	}
	tr := snap.Transfer[port]
	if tr.Upload != workers*loops || tr.Download != workers*loops*2 {
		t.Fatalf("unexpected concurrent transfer: %+v", tr)
	}
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("free port failed: %v", err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}
