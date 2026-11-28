package transport

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/jashok5/shadowsocks-go/internal/atp/protocol"
)

func testFrame() *protocol.Frame {
	return &protocol.Frame{Header: protocol.Header{Magic: protocol.Magic, Version: protocol.VersionV1, Type: protocol.TypePing}}
}

func TestWriteDoesNotClearReadDeadline(t *testing.T) {
	local, remote := net.Pipe()
	defer local.Close()
	defer remote.Close()
	c := &tcpConn{conn: local}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	read := make(chan error, 1)
	go func() { _, err := c.ReadFrame(ctx); read <- err }()
	go func() { _, _ = protocol.ReadFrame(remote) }()
	if err := c.WriteFrame(context.Background(), testFrame()); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-read:
		var ne net.Error
		if !errors.Is(err, context.DeadlineExceeded) && !(errors.As(err, &ne) && ne.Timeout()) {
			t.Fatalf("expected timeout: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("write cleared pending read timeout")
	}
}

func TestReadCancellationAndTLSHandshakeTimeout(t *testing.T) {
	for _, useTLS := range []bool{false, true} {
		t.Run(map[bool]string{false: "frame", true: "tls"}[useTLS], func(t *testing.T) {
			local, remote := net.Pipe()
			defer local.Close()
			defer remote.Close()
			var raw net.Conn = local
			if useTLS {
				raw = tls.Server(local, &tls.Config{})
			}
			c := &tcpConn{conn: raw}
			// Inspecting ALPN must never initiate a blocking TLS handshake.
			alpnDone := make(chan struct{})
			go func() { _ = c.NegotiatedALPN(); close(alpnDone) }()
			select {
			case <-alpnDone:
			case <-time.After(time.Second):
				t.Fatal("ALPN blocked")
			}
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			go func() { _, err := c.ReadFrame(ctx); done <- err }()
			cancel()
			select {
			case err := <-done:
				if err == nil {
					t.Fatal("expected cancellation")
				}
			case <-time.After(time.Second):
				t.Fatal("read ignored cancellation")
			}
		})
	}
}

func TestQUICCloseReleasesPort(t *testing.T) {
	var addr string
	for range 3 {
		listen := addr
		if listen == "" {
			listen = "127.0.0.1:0"
		}
		ln, err := ListenQUIC(listen, &tls.Config{NextProtos: []string{"atp"}})
		if err != nil {
			t.Fatal(err)
		}
		addr = ln.Addr()
		if err := ln.Close(); err != nil {
			t.Fatal(err)
		}
		if err := ln.Close(); err != nil {
			t.Fatal(err)
		}
	}
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		t.Fatalf("UDP socket leaked: %v", err)
	}
	pc.Close()
}

func TestTLSHandshakeDeadline(t *testing.T) {
	local, remote := net.Pipe()
	defer local.Close()
	defer remote.Close()
	c := &tcpConn{conn: tls.Server(local, &tls.Config{})}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := c.ReadFrame(ctx); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("silent TLS peer did not time out")
		}
	case <-time.After(time.Second):
		t.Fatal("TLS handshake exceeded deadline")
	}
}

func TestPartialFrameTimeoutIsNotIdle(t *testing.T) {
	local, remote := net.Pipe()
	defer local.Close()
	defer remote.Close()
	c := &tcpConn{conn: local}
	go func() { _, _ = remote.Write([]byte{'A', 'T'}) }()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	_, err := c.ReadFrame(ctx)
	var ne net.Error
	if err == nil || errors.As(err, &ne) {
		t.Fatalf("partial frame must be fatal, not retryable: %v", err)
	}
}
