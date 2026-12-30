package srtpwrap

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"
)

func listenLocal(t *testing.T) *Server {
	t.Helper()
	srv, err := Listen(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	return srv
}

func (s *Server) counts() (sessions, unfinished int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.sessions), len(s.knocking) + len(s.pending)
}

// clientSocket: a socket the server holds no session for. The kernel hands a
// closed socket's port out again, and the session a stranger's forged hello
// opened from that port is deaf to a real hello until it runs out — the
// server's behaviour, and not what these tests ask about.
func clientSocket(t *testing.T, srv *Server) *net.UDPConn {
	t.Helper()
	var taken []*net.UDPConn
	defer func() {
		for _, c := range taken {
			_ = c.Close()
		}
	}()
	for {
		uc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		srv.mu.Lock()
		_, held := srv.sessions[uc.LocalAddr().String()]
		srv.mu.Unlock()
		if !held {
			t.Cleanup(func() { _ = uc.Close() })
			return uc
		}
		taken = append(taken, uc)
	}
}

func connect(t *testing.T, srv *Server) (client, server net.Conn) {
	t.Helper()
	uc := clientSocket(t, srv)
	ctx, cancel := context.WithTimeout(context.Background(), HandshakeTimeout)
	defer cancel()
	var err error
	client, err = Client(ctx, uc, srv.Addr())
	if err != nil {
		t.Fatalf("handshake: %v", err)
	}
	server, err = srv.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return client, server
}

func strangers(t *testing.T, srv *Server, n int, pkt []byte) {
	t.Helper()
	for i := 0; i < n; i++ {
		c, err := net.DialUDP("udp", nil, srv.Addr().(*net.UDPAddr))
		if err != nil {
			t.Fatal(err)
		}
		_, _ = c.Write(pkt)
		_ = c.Close()
		if i%50 == 0 {
			time.Sleep(time.Millisecond) // the socket's buffer is small
		}
	}
	time.Sleep(200 * time.Millisecond)
}

// Any address may send a packet: noise opens nothing, handshakes that are
// begun and left are bounded, and a real client gets in past them.
func TestStrangersAreBounded(t *testing.T) {
	srv := listenLocal(t)
	for _, noise := range [][]byte{{0}, {22}, {0x80, 100, 0, 0}, bytes.Repeat([]byte{23}, 100)} {
		strangers(t, srv, 100, noise)
	}
	if n, _ := srv.counts(); n != 0 {
		t.Fatalf("noise opened %d sessions", n)
	}
	hello := make([]byte, 60)
	copy(hello, []byte{22, 0xfe, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 47, 1})
	strangers(t, srv, 2*maxKnocking, hello)
	if n, p := srv.counts(); n > maxKnocking || p != n || n == 0 {
		t.Fatalf("%d sessions, %d unfinished; the bound is %d", n, p, maxKnocking)
	}
	client, server := connect(t, srv)
	if _, err := client.Write([]byte("hi")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 1600)
	_ = server.SetReadDeadline(time.Now().Add(2 * time.Second))
	if n, err := server.Read(buf); err != nil || string(buf[:n]) != "hi" {
		t.Fatalf("read %q, %v", buf[:n], err)
	}
}

// Established sessions are not in the bound's way, and give their place back.
func TestAnEstablishedSessionIsNotPushedOut(t *testing.T) {
	srv := listenLocal(t)
	client, server := connect(t, srv)
	hello := make([]byte, 60)
	copy(hello, []byte{22, 0xfe, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 47, 1})
	strangers(t, srv, maxKnocking+50, hello)
	_, _ = client.Write([]byte("still here"))
	buf := make([]byte, 1600)
	_ = server.SetReadDeadline(time.Now().Add(2 * time.Second))
	if n, err := server.Read(buf); err != nil || string(buf[:n]) != "still here" {
		t.Fatalf("read %q, %v", buf[:n], err)
	}
}

// wantEnd: a Read that is parked returns because the other side said goodbye.
func wantEnd(t *testing.T, who string, c net.Conn) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Read(make([]byte, 1600)); err != net.ErrClosed {
		t.Fatalf("%s: %v, want the session's end", who, err)
	}
}

func TestTheGoodbyeIsHeard(t *testing.T) {
	srv := listenLocal(t)
	client, server := connect(t, srv)
	_ = server.Close()
	wantEnd(t, "client, the server's session closed", client)

	client, server = connect(t, srv)
	_ = client.Close()
	wantEnd(t, "server, the client closed", server)
	if n, _ := srv.counts(); n != 0 {
		t.Fatalf("%d sessions kept behind their end", n)
	}

	client, _ = connect(t, srv)
	_ = srv.Close() // the whole listener: a restart
	wantEnd(t, "client, the listener closed", client)
}

// An unencrypted alert from the client's address is anybody's.
func TestAPlainAlertEndsNothing(t *testing.T) {
	srv := listenLocal(t)
	client, server := connect(t, srv)
	raw := client.(*wrappedConn).underlay
	for _, desc := range []byte{0, 40} {
		if _, err := raw.WriteTo([]byte{21, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 9, desc, 0, 2, 2, desc}, srv.Addr()); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(100 * time.Millisecond)
	_, _ = client.Write([]byte("on"))
	buf := make([]byte, 1600)
	_ = server.SetReadDeadline(time.Now().Add(2 * time.Second))
	if n, err := server.Read(buf); err != nil || string(buf[:n]) != "on" {
		t.Fatalf("read %q, %v", buf[:n], err)
	}
}
