package proxy

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"testing"
	"time"

	"github.com/jashok5/shadowsocks-go/internal/atp/protocol"
	"github.com/jashok5/shadowsocks-go/internal/atp/state"
	"go.uber.org/zap"
)

func authSnapshot(password, token string) state.Snapshot {
	u := state.UserPolicy{UserID: 1, Password: password, Token: "user-token"}
	return state.Snapshot{Node: state.NodeInfo{Server: "node;token=" + token}, UsersByID: map[int32]state.UserPolicy{1: u}, UsersByPwd: map[string][]state.UserPolicy{password: {u}}}
}

func TestResumeUsesCurrentAuthorization(t *testing.T) {
	for _, change := range []string{"delete", "password", "node-token", "delete-readd", "password-revert", "kick", "limits", "ambiguous"} {
		t.Run(change, func(t *testing.T) {
			store := state.NewStore()
			store.Update(authSnapshot("pwd", "node-token"))
			s, err := New(Config{TLSConfig: &tls.Config{}}, zap.NewNop(), store)
			if err != nil {
				t.Fatal(err)
			}
			s.rememberResumeUser(10, store.Load().UsersByID[1])
			switch change {
			case "delete":
				store.Update(state.Snapshot{})
			case "password":
				store.Update(authSnapshot("new", "node-token"))
			case "node-token":
				store.Update(authSnapshot("pwd", "new"))
			case "delete-readd":
				store.Update(state.Snapshot{})
				store.Update(authSnapshot("pwd", "node-token"))
			case "password-revert":
				store.Update(authSnapshot("new", "node-token"))
				store.Update(authSnapshot("pwd", "node-token"))
			case "kick":
				s.KickUsers([]int32{1})
			case "limits":
				snap := authSnapshot("pwd", "node-token")
				u := snap.UsersByID[1]
				u.NodeConnector = 9
				snap.UsersByID[1] = u
				store.Update(snap)
			case "ambiguous":
				snap := authSnapshot("pwd", "node-token")
				snap.UsersByPwd["pwd"] = append(snap.UsersByPwd["pwd"], state.UserPolicy{UserID: 2, Password: "pwd"})
				store.Update(snap)
			}
			u, ok := s.loadResumeUser(10)
			if change == "limits" {
				if !ok || u.NodeConnector != 9 {
					t.Fatal("policy update must use current limits")
				}
			} else if ok {
				t.Fatal("stale authorization resumed")
			}
		})
	}
}

type scriptedConn struct {
	reads  chan *protocol.Frame
	writes chan *protocol.Frame
}

func (c *scriptedConn) ReadFrame(ctx context.Context) (*protocol.Frame, error) {
	select {
	case f, ok := <-c.reads:
		if !ok {
			return nil, io.EOF
		}
		return f, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}
func (c *scriptedConn) WriteFrame(_ context.Context, f *protocol.Frame) error {
	c.writes <- f
	return nil
}
func (c *scriptedConn) Close() error           { return nil }
func (c *scriptedConn) RemoteAddr() string     { return "127.0.0.1:1000" }
func (c *scriptedConn) LocalAddr() string      { return "127.0.0.1:2000" }
func (c *scriptedConn) NegotiatedALPN() string { return "atp" }
func (c *scriptedConn) Network() string        { return "tcp" }

func TestRejectedStreamKeepsSessionAlive(t *testing.T) {
	store := state.NewStore()
	store.Update(authSnapshot("pwd", "node-token"))
	s, err := New(Config{TLSConfig: &tls.Config{}, IdleTimeout: time.Second}, zap.NewNop(), store)
	if err != nil {
		t.Fatal(err)
	}
	c := &scriptedConn{reads: make(chan *protocol.Frame, 8), writes: make(chan *protocol.Frame, 8)}
	hello, _ := protocol.EncodeTLVs([]protocol.TLV{{Type: tlvClientNonce, Value: []byte("nonce")}, {Type: tlvCoverToken, Value: []byte{1}}})
	c.reads <- &protocol.Frame{Header: protocol.Header{Type: protocol.TypeHello}, Payload: hello}
	done := make(chan struct{})
	go func() { s.serveConn(context.Background(), c); close(done) }()
	defer func() { close(c.reads); <-done }()
	read := func() *protocol.Frame {
		t.Helper()
		select {
		case f := <-c.writes:
			return f
		case <-time.After(2 * time.Second):
			t.Fatal("missing response")
			return nil
		}
	}
	sid := read().Header.SessionID
	auth, _ := protocol.EncodeTLVs([]protocol.TLV{{Type: tlvAuthToken, Value: []byte("node-token")}, {Type: tlvAuthPassword, Value: []byte("pwd")}})
	cover, _ := buildCoverEnvelopeTLV("h2", auth)
	c.reads <- &protocol.Frame{Header: protocol.Header{Type: protocol.TypeAuth, SessionID: sid}, Payload: cover}
	if f := read(); f.Header.Type != protocol.TypeAuth {
		t.Fatalf("auth response: %v", f)
	}
	// Keep a real UDP stream alive while another OPEN is rejected.
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	go func() {
		buf := make([]byte, 128)
		n, addr, err := udp.ReadFrom(buf)
		if err == nil {
			_, _ = udp.WriteTo(buf[:n], addr)
		}
	}()
	addr := udp.LocalAddr().(*net.UDPAddr)
	open, err := protocol.EncodeOpenStreamPayload(protocol.OpenStreamRequest{Network: protocol.NetworkUDP, Host: "127.0.0.1", Port: uint16(addr.Port)})
	if err != nil {
		t.Fatal(err)
	}
	c.reads <- &protocol.Frame{Header: protocol.Header{Type: protocol.TypeOpenStream, SessionID: sid, StreamID: 4}, Payload: open}
	// A malformed OPEN is a stream failure. Existing clients understand CLOSE.
	c.reads <- &protocol.Frame{Header: protocol.Header{Type: protocol.TypeOpenStream, SessionID: sid, StreamID: 2}}
	if f := read(); f.Header.Type != protocol.TypeCloseStream || f.Header.StreamID != 2 {
		t.Fatalf("expected stream close, got %v", f)
	}
	c.reads <- &protocol.Frame{Header: protocol.Header{Type: protocol.TypeDatagram, SessionID: sid, StreamID: 4}, Payload: []byte("unaffected")}
	if f := read(); f.Header.Type != protocol.TypeDatagram || f.Header.StreamID != 4 || string(f.Payload) != "unaffected" {
		t.Fatalf("other stream interrupted: %v", f)
	}
	c.reads <- &protocol.Frame{Header: protocol.Header{Type: protocol.TypePing, SessionID: sid}, Payload: []byte("still-alive")}
	if f := read(); f.Header.Type != protocol.TypePing || string(f.Payload) != "still-alive" {
		t.Fatalf("session did not survive: %v", f)
	}
}
