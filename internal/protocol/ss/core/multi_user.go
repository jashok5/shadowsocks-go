package core

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"sort"
	"sync"

	"github.com/jashok5/shadowsocks-go/internal/protocol/ss/shadowaead"
)

type userCipher struct {
	id     int
	cipher *aeadCipher
}

type multiUserCipher struct{ users []userCipher }

func NewMultiUserCipher(method string, passwords map[int]string) (Cipher, error) {
	ids := make([]int, 0, len(passwords))
	for id := range passwords {
		ids = append(ids, id)
	}
	sort.Ints(ids)
	users := make([]userCipher, 0, len(ids))
	seen := make(map[string]bool, len(ids))
	for _, id := range ids {
		password := passwords[id]
		if id <= 0 || password == "" || seen[password] {
			return nil, fmt.Errorf("invalid or duplicate SS password: user_id=%d", id)
		}
		picked, err := PickCipher(method, nil, password)
		if err != nil {
			return nil, err
		}
		cipher, ok := picked.(*aeadCipher)
		if !ok {
			return nil, fmt.Errorf("SS multi-user requires an authenticated cipher")
		}
		users = append(users, userCipher{id: id, cipher: cipher})
		seen[password] = true
	}
	return &multiUserCipher{users: users}, nil
}

func (m *multiUserCipher) StreamConn(conn net.Conn) net.Conn {
	return &multiUserConn{Conn: conn, users: m.users}
}

func (m *multiUserCipher) PacketConn(conn net.PacketConn) net.PacketConn {
	return &multiUserPacketConn{PacketConn: conn, users: m.users}
}

type replayConn struct {
	net.Conn
	reader io.Reader
}

func (c *replayConn) Read(p []byte) (int, error) { return c.reader.Read(p) }

type multiUserConn struct {
	net.Conn
	users  []userCipher
	once   sync.Once
	stream net.Conn
	userID int
	err    error
}

func (c *multiUserConn) UserID() int { return c.userID }

func (c *multiUserConn) authenticate() {
	if len(c.users) == 0 {
		c.err = fmt.Errorf("SS user list is empty")
		return
	}
	size := c.users[0].cipher.SaltSize()
	header := make([]byte, size+2+16)
	if _, c.err = io.ReadFull(c.Conn, header); c.err != nil {
		return
	}
	for _, user := range c.users {
		aead, err := user.cipher.Decrypter(header[:size])
		if err != nil {
			continue
		}
		if _, err = aead.Open(nil, make([]byte, aead.NonceSize()), header[size:], nil); err != nil {
			continue
		}
		c.userID = user.id
		c.stream = user.cipher.StreamConn(&replayConn{Conn: c.Conn, reader: io.MultiReader(bytes.NewReader(header), c.Conn)})
		return
	}
	c.err = fmt.Errorf("SS authentication failed")
}

func (c *multiUserConn) Read(p []byte) (int, error) {
	c.once.Do(c.authenticate)
	if c.err != nil {
		return 0, c.err
	}
	return c.stream.Read(p)
}

func (c *multiUserConn) Write(p []byte) (int, error) {
	c.once.Do(c.authenticate)
	if c.err != nil {
		return 0, c.err
	}
	return c.stream.Write(p)
}

type userPacketAddr struct {
	net.Addr
	user userCipher
}

func (a *userPacketAddr) UserID() int { return a.user.id }

type multiUserPacketConn struct {
	net.PacketConn
	users []userCipher
}

func (c *multiUserPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	buf := make([]byte, 64*1024)
	n, addr, err := c.PacketConn.ReadFrom(buf)
	if err != nil {
		return 0, addr, err
	}
	for _, user := range c.users {
		plain, err := shadowaead.Unpack(p, buf[:n], user.cipher)
		if err == nil {
			return len(plain), &userPacketAddr{Addr: addr, user: user}, nil
		}
	}
	return 0, addr, fmt.Errorf("SS packet authentication failed")
}

func (c *multiUserPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	userAddr, ok := addr.(*userPacketAddr)
	if !ok {
		return 0, fmt.Errorf("SS packet user is unavailable")
	}
	buf := make([]byte, 64*1024)
	packet, err := shadowaead.Pack(buf, p, userAddr.user.cipher)
	if err != nil {
		return 0, err
	}
	if _, err = c.PacketConn.WriteTo(packet, userAddr.Addr); err != nil {
		return 0, err
	}
	return len(p), nil
}
