package runtime

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	vmess "github.com/sagernet/sing-vmess"
	"github.com/sagernet/sing-vmess/packetaddr"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const vlessPacketIdle = 2 * time.Minute

func isVLESSPacketAddr(destination M.Socksaddr) bool {
	return destination.Fqdn == packetaddr.SeqPacketMagicAddress
}

type vlessPacketConn struct {
	net.Conn
	destination M.Socksaddr
}

func newVLESSPacketConn(conn net.Conn, destination M.Socksaddr) net.PacketConn {
	packets := &vlessPacketConn{Conn: conn, destination: destination}
	if isVLESSPacketAddr(destination) {
		return packetaddr.NewConn(packets, M.Socksaddr{})
	}
	return packets
}

func (c *vlessPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	var header [2]byte
	if _, err := io.ReadFull(c.Conn, header[:]); err != nil {
		return 0, nil, err
	}
	length := int(binary.BigEndian.Uint16(header[:]))
	if length > len(p) {
		_, _ = io.CopyN(io.Discard, c.Conn, int64(length))
		return 0, nil, io.ErrShortBuffer
	}
	n, err := io.ReadFull(c.Conn, p[:length])
	if c.destination.IsFqdn() {
		return n, c.destination, err
	}
	return n, c.destination.UDPAddr(), err
}

func (c *vlessPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	if len(p) > 65535 {
		return 0, io.ErrShortBuffer
	}
	frame := binary.BigEndian.AppendUint16(nil, uint16(len(p)))
	frame = append(frame, p...)
	written, err := writeVLESSBuffer(c.Conn, frame)
	if written >= 2 {
		return max(0, written-2), err
	}
	return 0, err
}

func (d *VLESSDriver) relayVLESSPackets(ctx context.Context, client net.PacketConn, policy *ProtocolPolicy, userID int) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	remote, err := net.ListenUDP("udp", nil)
	if err != nil {
		return
	}
	defer remote.Close()
	stop := context.AfterFunc(ctx, func() { _ = remote.Close(); _ = client.Close() })
	defer stop()
	_ = remote.SetReadDeadline(time.Now().Add(vlessPacketIdle))
	var peerMu sync.Mutex
	peers := make(map[netip.AddrPort]time.Time)
	done := make(chan struct{}, 2)
	go func() {
		defer func() { done <- struct{}{} }()
		payload := make([]byte, 65535)
		for {
			n, addr, err := client.ReadFrom(payload)
			if err != nil {
				return
			}
			if n > 65507 || addr == nil {
				continue
			}
			destination := M.SocksaddrFromNet(addr)
			if destination.Port == 0 || !destination.IsValid() {
				continue
			}
			ip := destination.Addr
			if destination.IsFqdn() {
				lookupCtx, cancel := context.WithTimeout(ctx, vlessHandshakeTimeout)
				ips, lookupErr := net.DefaultResolver.LookupNetIP(lookupCtx, "ip", destination.Fqdn)
				cancel()
				if lookupErr != nil || len(ips) == 0 {
					continue
				}
				ip = ips[0]
			}
			peer := netip.AddrPortFrom(ip.Unmap(), destination.Port)
			if waitVLESS(ctx, policy, userID, n, true) != nil {
				return
			}
			now := time.Now()
			peerMu.Lock()
			if _, exists := peers[peer]; !exists && len(peers) >= 256 {
				for key, expires := range peers {
					if !now.Before(expires) {
						delete(peers, key)
					}
				}
				if len(peers) >= 256 {
					peerMu.Unlock()
					continue
				}
			}
			peers[peer] = now.Add(vlessPacketIdle)
			peerMu.Unlock()
			written, err := remote.WriteToUDPAddrPort(payload[:n], peer)
			if err != nil {
				continue
			}
			d.recordVLESSTraffic(policy, userID, written, true)
			_ = remote.SetReadDeadline(time.Now().Add(vlessPacketIdle))
		}
	}()
	go func() {
		defer func() { done <- struct{}{} }()
		payload := make([]byte, 65535)
		for {
			n, peer, err := remote.ReadFromUDPAddrPort(payload)
			if err != nil {
				return
			}
			peer = netip.AddrPortFrom(peer.Addr().Unmap(), peer.Port())
			now := time.Now()
			peerMu.Lock()
			expires, exists := peers[peer]
			allowed := exists && now.Before(expires)
			peerMu.Unlock()
			if !allowed {
				continue
			}
			if waitVLESS(ctx, policy, userID, n, false) != nil {
				return
			}
			_ = remote.SetReadDeadline(time.Now().Add(vlessPacketIdle))
			written, err := client.WriteTo(payload[:n], net.UDPAddrFromAddrPort(peer))
			d.recordVLESSTraffic(policy, userID, written, false)
			if err != nil {
				return
			}
		}
	}()
	<-done
	cancel()
	_ = remote.Close()
	_ = client.Close()
	<-done
}

type vlessMuxHandler struct {
	driver *VLESSDriver
	policy *ProtocolPolicy
	userID int
	mu     sync.Mutex
	closed bool
	active sync.WaitGroup
}

func (h *vlessMuxHandler) register() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return false
	}
	h.active.Add(1)
	return true
}

func (h *vlessMuxHandler) NewConnectionEx(ctx context.Context, conn net.Conn, _, destination M.Socksaddr, _ N.CloseHandlerFunc) {
	if !h.register() {
		return
	}
	defer h.active.Done()
	defer conn.Close()
	if !destination.IsValid() || destination.Port == 0 {
		return
	}
	remote, err := (&net.Dialer{Timeout: vlessHandshakeTimeout}).DialContext(ctx, "tcp", destination.String())
	if err != nil {
		return
	}
	defer remote.Close()
	h.driver.relay(ctx, conn, remote, h.policy, h.userID)
}

func (h *vlessMuxHandler) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, _, _ M.Socksaddr, _ N.CloseHandlerFunc) {
	if !h.register() {
		return
	}
	defer h.active.Done()
	defer conn.Close()
	h.driver.relayVLESSPackets(ctx, bufio.NewNetPacketConn(conn), h.policy, h.userID)
}

func (d *VLESSDriver) serveVLESSMux(ctx context.Context, conn net.Conn, policy *ProtocolPolicy, userID int) {
	handler := &vlessMuxHandler{driver: d, policy: policy, userID: userID}
	_ = vmess.HandleMuxConnection(ctx, conn, M.SocksaddrFromNet(conn.RemoteAddr()), handler)
	handler.mu.Lock()
	handler.closed = true
	handler.mu.Unlock()
	_ = conn.Close()
	handler.active.Wait()
}
