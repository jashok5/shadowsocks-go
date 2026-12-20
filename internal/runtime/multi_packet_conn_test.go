package runtime

import (
	"net"
	"testing"
	"time"
)

func TestMultiPacketConnWritesBackOnReceivingListener(t *testing.T) {
	first, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	second, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	combined := newMultiPacketConn([]net.PacketConn{first, second})
	defer combined.Close()

	client, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if _, err := client.WriteTo([]byte("request"), second.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	if err := combined.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	buffer := make([]byte, 32)
	n, addr, err := combined.ReadFrom(buffer)
	if err != nil || string(buffer[:n]) != "request" {
		t.Fatalf("read request: n=%d err=%v", n, err)
	}
	if _, err := combined.WriteTo([]byte("response"), addr); err != nil {
		t.Fatal(err)
	}
	if err := client.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	n, _, err = client.ReadFrom(buffer)
	if err != nil || string(buffer[:n]) != "response" {
		t.Fatalf("read response: n=%d err=%v", n, err)
	}
}
