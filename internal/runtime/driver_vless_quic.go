package runtime

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"sync"

	"github.com/quic-go/quic-go"
)

type vlessQUICListener struct {
	*quic.Listener
	ctx      context.Context
	cancel   context.CancelFunc
	streams  chan net.Conn
	done     chan struct{}
	once     sync.Once
	closeErr error
}

func listenVLESSQUIC(ctx context.Context, address string, certificate func(*tls.ClientHelloInfo) (*tls.Certificate, error)) (net.Listener, error) {
	listener, err := quic.ListenAddr(address, &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{"h3"}, GetCertificate: certificate}, &quic.Config{})
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	l := &vlessQUICListener{Listener: listener, ctx: ctx, cancel: cancel, streams: make(chan net.Conn), done: make(chan struct{})}
	go l.run()
	return l, nil
}

func (l *vlessQUICListener) run() {
	var connections sync.WaitGroup
	defer close(l.done)
	defer close(l.streams)
	defer connections.Wait()
	defer l.cancel()
	for {
		conn, err := l.Listener.Accept(l.ctx)
		if err != nil {
			return
		}
		connections.Go(func() {
			defer conn.CloseWithError(0, "")
			for {
				stream, err := conn.AcceptStream(l.ctx)
				if err != nil {
					return
				}
				wrapped := &vlessQUICStream{Stream: stream, conn: conn}
				select {
				case l.streams <- wrapped:
				case <-l.ctx.Done():
					_ = wrapped.Close()
					return
				}
			}
		})
	}
}

func (l *vlessQUICListener) Accept() (net.Conn, error) {
	stream, ok := <-l.streams
	if !ok {
		return nil, net.ErrClosed
	}
	return stream, nil
}

func (l *vlessQUICListener) Close() error {
	l.once.Do(func() {
		l.cancel()
		l.closeErr = l.Listener.Close()
		<-l.done
	})
	return l.closeErr
}

type vlessQUICStream struct {
	*quic.Stream
	conn *quic.Conn
}

func (s *vlessQUICStream) LocalAddr() net.Addr  { return s.conn.LocalAddr() }
func (s *vlessQUICStream) RemoteAddr() net.Addr { return s.conn.RemoteAddr() }
func (s *vlessQUICStream) CloseWrite() error    { return s.Stream.Close() }
func (s *vlessQUICStream) Close() error {
	s.CancelRead(0)
	err := s.Stream.Close()
	if errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}
