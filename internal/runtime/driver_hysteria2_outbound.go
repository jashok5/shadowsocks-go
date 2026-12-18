package runtime

import (
	"fmt"
	"net"
	"strconv"
	"time"

	"github.com/apernet/hysteria/core/v2/server"
)

type hysteriaOutbound struct {
	driver *Hysteria2Driver
}

func (o *hysteriaOutbound) session(info *server.RequestInfo) (*hysteriaSession, error) {
	session := o.driver.findSession(info.AuthID)
	if session == nil || !session.authorized() {
		return nil, net.ErrClosed
	}
	return session, nil
}

func (o *hysteriaOutbound) TCP(info *server.RequestInfo, address string) (net.Conn, error) {
	session, err := o.session(info)
	if err != nil {
		return nil, err
	}
	dialer := net.Dialer{Timeout: 10 * time.Second}
	conn, err := dialer.DialContext(session.ctx, "tcp", address)
	if err != nil {
		return nil, err
	}
	release, ok := session.track(conn)
	if !ok {
		return nil, net.ErrClosed
	}
	if !session.authorized() {
		_ = conn.Close()
		return nil, net.ErrClosed
	}
	return &hysteriaTCPConn{Conn: conn, session: session, release: release}, nil
}

func (o *hysteriaOutbound) UDP(info *server.RequestInfo, _ string) (server.UDPConn, error) {
	session, err := o.session(info)
	if err != nil {
		return nil, err
	}
	conn, err := net.ListenUDP("udp", nil)
	if err != nil {
		return nil, err
	}
	release, ok := session.track(conn)
	if !ok {
		return nil, net.ErrClosed
	}
	if !session.authorized() {
		_ = conn.Close()
		return nil, net.ErrClosed
	}
	go closeUDPConnOnSessionEnd(session, conn)
	return &hysteriaUDPConn{conn: conn, session: session, release: release}, nil
}

func (o *hysteriaOutbound) CheckUDP(info *server.RequestInfo, _ string) error {
	_, err := o.session(info)
	return err
}

type hysteriaTCPConn struct {
	net.Conn
	session *hysteriaSession
	release func()
}

func (c *hysteriaTCPConn) Read(b []byte) (int, error) {
	if !c.session.authorized() {
		return 0, net.ErrClosed
	}
	return c.Conn.Read(b)
}

func (c *hysteriaTCPConn) Write(b []byte) (int, error) {
	if !c.session.authorized() {
		return 0, net.ErrClosed
	}
	return c.Conn.Write(b)
}

func (c *hysteriaTCPConn) Close() error {
	err := c.Conn.Close()
	c.release()
	return err
}

type hysteriaUDPConn struct {
	conn    *net.UDPConn
	session *hysteriaSession
	release func()
}

func (c *hysteriaUDPConn) ReadFrom(b []byte) (int, string, error) {
	if !c.session.authorized() {
		return 0, "", net.ErrClosed
	}
	n, addr, err := c.conn.ReadFromUDP(b)
	if !c.session.authorized() {
		return 0, "", net.ErrClosed
	}
	if addr == nil {
		return n, "", err
	}
	return n, addr.String(), err
}

func (c *hysteriaUDPConn) WriteTo(b []byte, address string) (int, error) {
	host, portText, err := net.SplitHostPort(address)
	if err != nil {
		return 0, err
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 0 || port > 65535 {
		return 0, fmt.Errorf("invalid UDP port %q", portText)
	}
	addresses, err := net.DefaultResolver.LookupIPAddr(c.session.ctx, host)
	if err != nil {
		return 0, err
	}
	if len(addresses) == 0 {
		return 0, fmt.Errorf("no IP addresses for %q", host)
	}
	if !c.session.authorized() {
		return 0, net.ErrClosed
	}
	addr := addresses[0]
	return c.conn.WriteToUDP(b, &net.UDPAddr{IP: addr.IP, Zone: addr.Zone, Port: port})
}

func closeUDPConnOnSessionEnd(session *hysteriaSession, conn net.Conn) {
	<-session.ctx.Done()
	_ = conn.Close()
}

func (c *hysteriaUDPConn) Close() error {
	err := c.conn.Close()
	c.release()
	return err
}
