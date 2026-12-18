package runtime

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestVLESSSingBoxInterop(t *testing.T) {
	binary := os.Getenv("VLESS_TEST_SING_BOX")
	if binary == "" {
		t.Skip("set VLESS_TEST_SING_BOX to an unmodified upstream sing-box binary")
	}
	certPath, keyPath := writeVLESSTestCertificate(t)
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serveTCP := func(listener net.Listener) {
		t.Cleanup(func() { _ = listener.Close() })
		go func() {
			for {
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				go func() { defer conn.Close(); _, _ = io.Copy(conn, conn) }()
			}
		}()
	}
	echo := listenVLESSTestTCP(t)
	serveTCP(echo)
	decoy := listenVLESSTestTCP(t)
	serveTCP(tls.NewListener(decoy, &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}, NextProtos: []string{"h2", "http/1.1"}}))
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = udp.Close() })
	go func() {
		buffer := make([]byte, 65535)
		for {
			n, peer, err := udp.ReadFromUDP(buffer)
			if err != nil {
				return
			}
			_, _ = udp.WriteToUDP(buffer[:n], peer)
		}
	}()
	const credential = "550e8400-e29b-41d4-a716-446655440000"
	for _, mode := range []struct{ name, transport, security, flow, network, encoding string }{
		{"tls", "tcp", "tls", "", "tcp", ""},
		{"ws", "ws", "tls", "", "tcp", ""},
		{"grpc", "grpc", "tls", "", "tcp", ""},
		{"http", "http", "tls", "", "tcp", ""},
		{"httpupgrade", "httpupgrade", "tls", "", "tcp", ""},
		{"quic", "quic", "tls", "", "tcp", ""},
		{"reality", "tcp", "reality", "", "tcp", ""},
		{"vision", "tcp", "reality", "xtls-rprx-vision", "tcp", ""},
		{"udp", "tcp", "tls", "", "udp", ""},
		{"packetaddr", "tcp", "tls", "", "udp", "packetaddr"},
		{"xudp", "tcp", "tls", "", "udp", "xudp"},
		{"vision-xudp", "tcp", "reality", "xtls-rprx-vision", "udp", "xudp"},
	} {
		t.Run(mode.name, func(t *testing.T) {
			if mode.flow != "" && !vlessVisionAvailable {
				t.Skip("requires with_utls")
			}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			serverPort, clientPort := reserveVLESSTestPort(t), reserveVLESSTestPort(t)
			users := []ProtocolUser{{ID: 1, Credential: credential, Enabled: true}}
			cfg := NodeProtocolConfig{NodeID: 1, Sort: 15, ListenAddress: "127.0.0.1", ListenPort: serverPort, TLSMode: mode.security, Transport: mode.transport, Flow: mode.flow, Users: users, TLSCertFile: certPath, TLSKeyFile: keyPath}
			tlsOpts := map[string]any{"enabled": true, "server_name": "localhost", "certificate_path": certPath}
			if mode.security == "reality" {
				cfg.RealityServerName, cfg.RealityShortID = "localhost", "0123abcd"
				cfg.RealityServer = decoy.Addr().String()
				cfg.RealityPrivateKey = base64.RawURLEncoding.EncodeToString(key.Bytes())
				delete(tlsOpts, "certificate_path")
				tlsOpts["utls"] = map[string]any{"enabled": true, "fingerprint": "chrome"}
				tlsOpts["reality"] = map[string]any{"enabled": true, "public_key": base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes()), "short_id": cfg.RealityShortID}
			}
			outbound := map[string]any{"type": "vless", "server": "127.0.0.1", "server_port": serverPort, "uuid": credential, "tls": tlsOpts, "flow": mode.flow, "packet_encoding": mode.encoding}
			switch mode.transport {
			case "ws", "http", "httpupgrade":
				cfg.TransportPath = "/vless"
				outbound["transport"] = map[string]any{"type": mode.transport, "path": cfg.TransportPath}
			case "grpc":
				cfg.ServiceName = "vless.test"
				outbound["transport"] = map[string]any{"type": "grpc", "service_name": cfg.ServiceName}
			case "quic":
				outbound["transport"] = map[string]any{"type": "quic"}
			}
			registry := NewNodeProtocolRegistry()
			if err := registry.Register(15, NewVLESSDriver); err != nil {
				t.Fatal(err)
			}
			manager, err := NewNodeProtocolManager(registry)
			if err != nil {
				t.Fatal(err)
			}
			if err := manager.Apply(ctx, cfg); err != nil {
				t.Fatal(err)
			}
			defer manager.Stop(context.Background())
			targetPort := echo.Addr().(*net.TCPAddr).Port
			if mode.network == "udp" {
				targetPort = udp.LocalAddr().(*net.UDPAddr).Port
			}
			settings := map[string]any{"inbounds": []any{map[string]any{"type": "direct", "listen": "127.0.0.1", "listen_port": clientPort, "network": mode.network, "override_address": "127.0.0.1", "override_port": targetPort}}, "outbounds": []any{outbound}}
			body, err := json.Marshal(settings)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "client.json")
			if err := os.WriteFile(path, body, 0600); err != nil {
				t.Fatal(err)
			}
			logPath := filepath.Join(t.TempDir(), "sing-box.log")
			log, err := os.Create(logPath)
			if err != nil {
				t.Fatal(err)
			}
			defer log.Close()
			cmd := exec.CommandContext(ctx, binary, "run", "-c", path)
			cmd.Stdout, cmd.Stderr = log, log
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() {
				cancel()
				_ = cmd.Wait()
				if t.Failed() {
					data, _ := os.ReadFile(logPath)
					t.Log(string(data))
				}
			}()
			address := (&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: clientPort}).String()
			var conn net.Conn
			for ctx.Err() == nil {
				conn, err = net.DialTimeout(mode.network, address, 100*time.Millisecond)
				if err == nil {
					_ = conn.SetDeadline(time.Now().Add(150 * time.Millisecond))
					if _, err = conn.Write([]byte("ping")); err == nil {
						var reply [4]byte
						if _, err = io.ReadFull(conn, reply[:]); err == nil && string(reply[:]) == "ping" {
							break
						}
					}
					_ = conn.Close()
					conn = nil
				}
				time.Sleep(20 * time.Millisecond)
			}
			if conn == nil {
				snapshot, _ := manager.Snapshot(t.Context())
				t.Fatalf("no echo through %s: %v; driver error: %s", mode.name, err, snapshot.LastError)
			}
			defer conn.Close()
			for {
				snapshot, err := manager.Snapshot(ctx)
				if err != nil {
					t.Fatal(err)
				}
				traffic := snapshot.UserTransfer[1]
				if traffic.Upload == 4 && traffic.Download == 4 {
					break
				}
				if ctx.Err() != nil || traffic.Upload > 4 || traffic.Download > 4 {
					t.Fatalf("unexpected payload accounting: %+v", traffic)
				}
				time.Sleep(time.Millisecond)
			}
		})
	}
}

func runVLESSInteropClient(t *testing.T, ctx context.Context, binary string, clientPort, serverPort, echoPort int, credential string, cfg NodeProtocolConfig, publicKey string) int {
	t.Helper()
	tlsOpts := map[string]any{"enabled": true, "server_name": "localhost", "utls": map[string]any{"enabled": true, "fingerprint": "chrome"}}
	if cfg.TLSMode == "reality" {
		tlsOpts["reality"] = map[string]any{"enabled": true, "public_key": publicKey, "short_id": cfg.RealityShortID}
	}
	outbound := map[string]any{"type": "vless", "server": "127.0.0.1", "server_port": serverPort, "uuid": credential, "tls": tlsOpts, "flow": cfg.Flow}
	settings := map[string]any{"inbounds": []any{map[string]any{"type": "direct", "listen": "127.0.0.1", "listen_port": clientPort, "network": "tcp", "override_address": "127.0.0.1", "override_port": echoPort}}, "outbounds": []any{outbound}}
	body, err := json.Marshal(settings)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "long-client.json")
	if err := os.WriteFile(path, body, 0600); err != nil {
		t.Fatal(err)
	}
	log, err := os.Create(filepath.Join(t.TempDir(), "sing-box.log"))
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, binary, "run", "-c", path)
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Start(); err != nil {
		_ = log.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait(); _ = log.Close() })
	address := (&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: clientPort}).String()
	for ctx.Err() == nil {
		conn, err := net.DialTimeout("tcp", address, 100*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return clientPort
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("sing-box direct inbound did not start")
	return 0
}

func listenVLESSTestTCP(t *testing.T) net.Listener {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return listener
}

func reserveVLESSTestPort(t *testing.T) int {
	t.Helper()
	listener := listenVLESSTestTCP(t)
	defer listener.Close()
	return listener.Addr().(*net.TCPAddr).Port
}
