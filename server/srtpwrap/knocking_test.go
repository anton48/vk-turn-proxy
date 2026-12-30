package srtpwrap

import (
	"context"
	"fmt"
	"net"
	"sync"
	"testing"
	"time"
)

func (s *Server) census() (sessions, knocking, pending int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.sessions), len(s.knocking), len(s.pending)
}

func forgedHello() []byte {
	hello := make([]byte, 60)
	copy(hello, []byte{22, 0xfe, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 47, 1})
	return hello
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); !cond(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("never: %s", what)
		}
	}
}

// gate lets a client's first pass datagrams through and holds the rest until
// release: a handshake stopped behind the cookie's answer.
type gate struct {
	net.PacketConn
	pass int

	mu   sync.Mutex
	n    int
	open bool
	held [][]byte
	to   net.Addr
}

func (g *gate) WriteTo(b []byte, a net.Addr) (int, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.n++; g.n > g.pass && !g.open {
		g.held, g.to = append(g.held, append([]byte(nil), b...)), a
		return len(b), nil
	}
	return g.PacketConn.WriteTo(b, a)
}

func (g *gate) tried() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.n
}

func (g *gate) release() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.open = true
	for _, b := range g.held {
		_, _ = g.PacketConn.WriteTo(b, g.to)
	}
}

// A client that has sent the cookie back is past the strangers: twice as many
// forged hellos as the knocking may hold arrive while its handshake stands
// still, and it finishes.
func TestAHandshakeThatAnsweredTheCookieKeepsItsPlace(t *testing.T) {
	srv := listenLocal(t)
	uc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = uc.Close() })
	g := &gate{PacketConn: uc, pass: 2} // the hello, and the hello with the cookie
	ctx, cancel := context.WithTimeout(context.Background(), HandshakeTimeout)
	defer cancel()
	type dialled struct {
		c   net.Conn
		err error
	}
	done := make(chan dialled, 1)
	go func() {
		c, err := Client(ctx, g, srv.Addr())
		done <- dialled{c, err}
	}()
	waitFor(t, "the client among the pending, nobody knocking", func() bool {
		_, k, p := srv.census()
		return k == 0 && p == 1
	})

	strangers(t, srv, 2*maxKnocking, forgedHello())
	if _, k, p := srv.census(); p != 1 || k == 0 || k > maxKnocking {
		t.Fatalf("behind the strangers: %d knocking, %d pending; want at most %d and the client's 1", k, p, maxKnocking)
	}

	g.release()
	d := <-done
	if d.err != nil {
		t.Fatalf("the client's handshake, let go behind the strangers: %v", d.err)
	}
	server, err := srv.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.c.Write([]byte("hi")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 1600)
	_ = server.SetReadDeadline(time.Now().Add(2 * time.Second))
	if n, err := server.Read(buf); err != nil || string(buf[:n]) != "hi" {
		t.Fatalf("the server read %q, %v", buf[:n], err)
	}
}

// A hello that pion can read and answers with its cookie is a knock all the
// same until the cookie comes back: the real client's own hello, its second
// datagram — the cookie's answer — held on the way.
func TestAHelloAloneIsStillAKnock(t *testing.T) {
	srv := listenLocal(t)
	uc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = uc.Close() })
	g := &gate{PacketConn: uc, pass: 1}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = Client(ctx, g, srv.Addr())
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	waitFor(t, "the client has the cookie and tries to send it back", func() bool { return g.tried() >= 2 })
	if s, k, p := srv.census(); s != 1 || k != 1 || p != 0 {
		t.Fatalf("the server has sent its cookie and heard nothing back: %d sessions, %d knocking, %d pending; want one knock", s, k, p)
	}
}

// A forged hello never gets past the knocking, and every real client is seen
// answering the cookie before its handshake is over — the pin on what
// isServerHello knows of the library's flights.
func TestOnlyTheCookiesAnswerMakesAHandshakePending(t *testing.T) {
	srv := listenLocal(t)
	strangers(t, srv, 100, forgedHello())
	if s, k, p := srv.census(); p != 0 || k != s || k == 0 {
		t.Fatalf("behind 100 forged hellos: %d sessions, %d knocking, %d pending; want all knocking", s, k, p)
	}
	for i := 0; i < 3; i++ {
		connect(t, srv)
	}
	srv.mu.Lock()
	late := srv.late
	srv.mu.Unlock()
	if late != 0 {
		t.Fatalf("%d of 3 handshakes finished with their cookie's answer unseen", late)
	}
}

// Those who answered are bounded too, and give way among themselves.
func TestThePendingGiveWayAmongThemselves(t *testing.T) {
	srv := listenLocal(t)
	var all []*serverSession
	for i := 0; i <= maxPending; i++ {
		srv.mu.Lock()
		sess := srv.open(fmt.Sprintf("192.0.2.1:%d", 10000+i))
		srv.mu.Unlock()
		srv.prove(sess, false)
		srv.prove(sess, false) // told twice: nothing more
		all = append(all, sess)
	}
	t.Cleanup(func() {
		for _, sess := range all {
			sess.cancel()
		}
	})
	if s, k, p := srv.census(); s != maxPending || k != 0 || p != maxPending {
		t.Fatalf("%d proved one by one: %d sessions, %d knocking, %d pending; want %d pending", maxPending+1, s, k, p, maxPending)
	}
	if all[0].ctx.Err() != context.Canceled || all[1].ctx.Err() != nil {
		t.Fatalf("the oldest's handshake: %v, the next one's: %v; want the oldest ended alone", all[0].ctx.Err(), all[1].ctx.Err())
	}
	// A knock arriving now takes nobody's place among the pending.
	srv.mu.Lock()
	srv.open("192.0.2.2:1")
	srv.mu.Unlock()
	if _, k, p := srv.census(); k != 1 || p != maxPending {
		t.Fatalf("a knock beside a full pending: %d knocking, %d pending", k, p)
	}
}

// Before the cookie's answer a session has no queue: what else arrives from
// its address is neither kept, nor counted as a full queue's drop, nor told.
func TestAKnockHasNoQueue(t *testing.T) {
	srv := listenLocal(t)
	lines := captureLog(t)
	QueueStats() // read and reset
	c, err := net.DialUDP("udp", nil, srv.Addr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	if _, err := c.Write(forgedHello()); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the knock's session", func() bool { s, _, _ := srv.census(); return s == 1 })
	media := make([]byte, 40)
	media[0], media[1] = 0x80, PayloadType
	for i := 0; i < 200; i++ {
		_, _ = c.Write(media)
	}
	time.Sleep(200 * time.Millisecond)
	srv.mu.Lock()
	sess := srv.sessions[c.LocalAddr().String()]
	queue := sess != nil && sess.rtpCh != nil
	srv.mu.Unlock()
	peak, drops, _, _ := QueueStats()
	if sess == nil || queue || peak != 0 || drops != 0 || lines.count() != 0 {
		t.Fatalf("a knock and 200 media-shaped packets: session %v, a queue %v, peak %d, drops %d, %d lines of log; want a session with no queue and nothing else",
			sess != nil, queue, peak, drops, lines.count())
	}
}

// Handshakes that run out are told within the budget; the rest are counted.
func TestFailedHandshakesAreToldWithinABudget(t *testing.T) {
	srv := listenLocal(t)
	srv.mu.Lock()
	srv.patience = 300 * time.Millisecond
	srv.mu.Unlock()
	srv.unfinished.mu.Lock()
	srv.unfinished.budget, srv.unfinished.every = 3, time.Hour
	srv.unfinished.mu.Unlock()
	lines := captureLog(t)
	strangers(t, srv, 10, forgedHello())
	waitFor(t, "the ten handshakes run out", func() bool { s, _, _ := srv.census(); return s == 0 })
	srv.unfinished.mu.Lock()
	untold := srv.unfinished.untold
	srv.unfinished.mu.Unlock()
	if lines.count() != 3 || untold != 7 {
		t.Fatalf("ten handshakes ran out: %d lines and %d counted; want 3 and 7", lines.count(), untold)
	}
	_ = srv.Close()
	srv.unfinished.mu.Lock()
	srv.unfinished.budget = 100 // room again: only a stopped teller refuses now
	srv.unfinished.mu.Unlock()
	if srv.unfinished.allow() {
		t.Fatal("a closed server still tells of handshakes")
	}
}
