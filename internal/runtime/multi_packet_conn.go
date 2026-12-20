package runtime

import (
	"errors"
	"net"
	"sync"
	"time"
)

type packetMessage struct {
	conn net.PacketConn
	addr net.Addr
	data []byte
	err  error
}

type multiPacketConn struct {
	conns        []net.PacketConn
	packets      chan packetMessage
	mu           sync.RWMutex
	remote       map[string]packetRoute
	closed       chan struct{}
	once         sync.Once
	deadlineMu   sync.RWMutex
	readDeadline time.Time
}

type packetRoute struct {
	conn net.PacketConn
	seen time.Time
}

func newMultiPacketConn(conns []net.PacketConn) *multiPacketConn {
	m := &multiPacketConn{conns: conns, packets: make(chan packetMessage, len(conns)*64), remote: make(map[string]packetRoute), closed: make(chan struct{})}
	go m.expireRoutes()
	for _, conn := range conns {
		go func(conn net.PacketConn) {
			buffer := make([]byte, 65535)
			for {
				n, addr, err := conn.ReadFrom(buffer)
				if err != nil {
					select {
					case m.packets <- packetMessage{err: err}:
					case <-m.closed:
					}
					return
				}
				data := append([]byte(nil), buffer[:n]...)
				m.mu.Lock()
				m.remote[addr.String()] = packetRoute{conn: conn, seen: time.Now()}
				m.mu.Unlock()
				select {
				case m.packets <- packetMessage{conn: conn, addr: addr, data: data}:
				case <-m.closed:
					return
				}
			}
		}(conn)
	}
	return m
}

func (m *multiPacketConn) ReadFrom(buffer []byte) (int, net.Addr, error) {
	m.deadlineMu.RLock()
	deadline := m.readDeadline
	m.deadlineMu.RUnlock()
	var timeout <-chan time.Time
	var timer *time.Timer
	if !deadline.IsZero() {
		timer = time.NewTimer(time.Until(deadline))
		defer timer.Stop()
		timeout = timer.C
	}
	select {
	case <-m.closed:
		return 0, nil, net.ErrClosed
	case <-timeout:
		return 0, nil, &net.OpError{Op: "read", Net: "udp", Err: packetTimeoutError{}}
	case packet := <-m.packets:
		if packet.err != nil {
			return 0, nil, packet.err
		}
		return copy(buffer, packet.data), packet.addr, nil
	}
}

func (m *multiPacketConn) WriteTo(data []byte, addr net.Addr) (int, error) {
	m.mu.RLock()
	route := m.remote[addr.String()]
	m.mu.RUnlock()
	if route.conn == nil || time.Since(route.seen) > 2*time.Minute {
		return 0, errors.New("no Hysteria2 listener for remote address")
	}
	return route.conn.WriteTo(data, addr)
}

func (m *multiPacketConn) Close() error {
	var result error
	m.once.Do(func() {
		close(m.closed)
		for _, conn := range m.conns {
			if err := conn.Close(); err != nil {
				result = errors.Join(result, err)
			}
		}
	})
	return result
}

func (m *multiPacketConn) LocalAddr() net.Addr { return m.conns[0].LocalAddr() }
func (m *multiPacketConn) SetDeadline(deadline time.Time) error {
	if err := m.SetReadDeadline(deadline); err != nil {
		return err
	}
	return m.SetWriteDeadline(deadline)
}
func (m *multiPacketConn) SetReadDeadline(deadline time.Time) error {
	m.deadlineMu.Lock()
	m.readDeadline = deadline
	m.deadlineMu.Unlock()
	return nil
}

func (m *multiPacketConn) expireRoutes() {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-m.closed:
			return
		case now := <-ticker.C:
			m.mu.Lock()
			for address, route := range m.remote {
				if now.Sub(route.seen) > 2*time.Minute {
					delete(m.remote, address)
				}
			}
			m.mu.Unlock()
		}
	}
}

type packetTimeoutError struct{}

func (packetTimeoutError) Error() string   { return "i/o timeout" }
func (packetTimeoutError) Timeout() bool   { return true }
func (packetTimeoutError) Temporary() bool { return true }
func (m *multiPacketConn) SetWriteDeadline(deadline time.Time) error {
	for _, conn := range m.conns {
		if err := conn.SetWriteDeadline(deadline); err != nil {
			return err
		}
	}
	return nil
}

var _ net.PacketConn = (*multiPacketConn)(nil)
