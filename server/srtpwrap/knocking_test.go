package srtpwrap

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func (s *Server) census() (sessions, knocking, pending int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.sessions) + len(s.knocks), len(s.knocking), len(s.pending)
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
		addr := fmt.Sprintf("192.0.2.1:%d", 10000+i)
		sess := srv.open(addr, addr+"-hello")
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
	srv.open("192.0.2.2:1", "192.0.2.2:1-hello")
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
	var sess *serverSession
	for _, k := range srv.knocks {
		if k.key == c.LocalAddr().String() {
			sess = k
		}
	}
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

// firstDatagram keeps the first datagram a client sends, and sends nothing.
type firstDatagram struct {
	net.PacketConn
	got chan []byte
}

func (c firstDatagram) WriteTo(b []byte, _ net.Addr) (int, error) {
	select {
	case c.got <- append([]byte(nil), b...):
	default:
	}
	return len(b), nil
}

// anotherHello: the first hello of a real handshake that is nobody's here.
func anotherHello(t *testing.T) []byte {
	t.Helper()
	uc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer uc.Close()
	c := firstDatagram{uc, make(chan []byte, 1)}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = Client(ctx, c, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9})
	}()
	hello := <-c.got
	cancel()
	<-done
	return hello
}

func talk(t *testing.T, client, server net.Conn) {
	t.Helper()
	if _, err := client.Write([]byte("hi")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 1600)
	_ = server.SetReadDeadline(time.Now().Add(2 * time.Second))
	if n, err := server.Read(buf); err != nil || string(buf[:n]) != "hi" {
		t.Fatalf("the server read %q, %v", buf[:n], err)
	}
}

// A hello that is not the client's, come from the client's very address before
// the client's own, costs the client nothing: it has a knock of its own, and
// the client's hello another.
func TestAStrangersHelloDoesNotSpoilTheAddress(t *testing.T) {
	cases := []struct {
		name     string
		hello    func(*testing.T) []byte
		answered bool
	}{
		{"a shape pion cannot read", func(*testing.T) []byte { return forgedHello() }, false},
		{"another handshake's hello", anotherHello, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			srv := listenLocal(t)
			uc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = uc.Close() })
			if _, err := uc.WriteTo(c.hello(t), srv.Addr()); err != nil {
				t.Fatal(err)
			}
			waitFor(t, "the stranger's knock", func() bool { _, k, _ := srv.census(); return k == 1 })
			if c.answered {
				// A hello pion can read is answered with a cookie, and that
				// answer is the stranger's: it is taken off the socket here. A
				// client that is handed it takes the cookie for its own, and
				// that is past any server's mending.
				_ = uc.SetReadDeadline(time.Now().Add(3 * time.Second))
				if _, _, err := uc.ReadFrom(make([]byte, 2048)); err != nil {
					t.Fatalf("the server's answer to the stranger's hello: %v", err)
				}
				_ = uc.SetReadDeadline(time.Time{})
			}
			ctx, cancel := context.WithTimeout(context.Background(), HandshakeTimeout)
			defer cancel()
			client, err := Client(ctx, uc, srv.Addr())
			if err != nil {
				t.Fatalf("the client's handshake on the address a stranger's hello came from: %v", err)
			}
			server, err := srv.Accept(ctx)
			if err != nil {
				t.Fatal(err)
			}
			talk(t, client, server)
		})
	}
}

// Hellos that are not the client's, come from its address while it has still
// to send its cookie back: each first hello opens a knock beside the client's,
// a later hello of a handshake that is not here opens nothing, and the client
// finishes.
func TestAHelloBesideTheClientsEndsNothing(t *testing.T) {
	srv := listenLocal(t)
	uc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = uc.Close() })
	g := &gate{PacketConn: uc, pass: 1}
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
	waitFor(t, "the client has the cookie and tries to send it back", func() bool { return g.tried() >= 2 })

	other := anotherHello(t)
	later := append([]byte(nil), other...)
	later[18], later[40] = 1, later[40]^0xff // a third handshake's, and not its first hello
	for _, b := range [][]byte{later, forgedHello(), other} {
		if _, err := uc.WriteTo(b, srv.Addr()); err != nil {
			t.Fatal(err)
		}
	}
	// The real hello went last: once its knock is there, the demux has had all three.
	waitFor(t, "the last hello's knock", func() bool {
		srv.mu.Lock()
		defer srv.mu.Unlock()
		return srv.knocks[uc.LocalAddr().String()+string(other[27:59])] != nil
	})
	if s, k, p := srv.census(); s != 3 || k != 3 || p != 0 {
		t.Fatalf("a later hello and two first ones beside the client's: %d sessions, %d knocking, %d pending; want the client's knock and two more", s, k, p)
	}

	g.release()
	d := <-done
	if d.err != nil {
		t.Fatalf("the client's handshake, strangers' hellos beside it: %v", d.err)
	}
	server, err := srv.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	talk(t, d.c, server)
}

// The same hello again — a client's retransmission — is the same knock's.
func TestAHelloAgainIsTheSameKnock(t *testing.T) {
	srv := listenLocal(t)
	uc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = uc.Close() })
	hello := anotherHello(t)
	again := append([]byte(nil), hello...)
	again[10]++ // the record's own sequence number moves on; the handshake's bytes do not
	shape := forgedHello()
	for _, b := range [][]byte{hello, again, shape} {
		if _, err := uc.WriteTo(b, srv.Addr()); err != nil {
			t.Fatal(err)
		}
	}
	// The shape went last: once its knock is there, the demux has had the two before it.
	waitFor(t, "the shape's knock", func() bool {
		srv.mu.Lock()
		defer srv.mu.Unlock()
		return srv.knocks[uc.LocalAddr().String()+string(shape[27:59])] != nil
	})
	if s, k, p := srv.census(); s != 2 || k != 2 || p != 0 {
		t.Fatalf("a hello sent twice, then a shape: %d sessions, %d knocking, %d pending; want two knocks", s, k, p)
	}
}

// Once a cookie has been answered from an address the address is that
// handshake's: a stranger's hello from it opens nothing.
func TestAnAnsweredAddressTakesNoKnock(t *testing.T) {
	srv := listenLocal(t)
	uc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = uc.Close() })
	g := &gate{PacketConn: uc, pass: 2}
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
	waitFor(t, "the client among the pending", func() bool { _, k, p := srv.census(); return k == 0 && p == 1 })
	for _, b := range [][]byte{forgedHello(), anotherHello(t)} {
		if _, err := uc.WriteTo(b, srv.Addr()); err != nil {
			t.Fatal(err)
		}
	}
	g.release()
	d := <-done
	if d.err != nil {
		t.Fatalf("the client's handshake: %v", d.err)
	}
	server, err := srv.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	talk(t, d.c, server) // behind the strangers' hellos on the same socket: the demux has had them
	if s, k, p := srv.census(); s != 1 || k != 0 || p != 0 {
		t.Fatalf("two strangers' hellos from an answered address: %d sessions, %d knocking, %d pending; want the client's session alone", s, k, p)
	}
}

// Two handshakes from one address: the first to answer its cookie has the
// address, the other is ended.
func TestTheFirstToAnswerOwnsTheAddress(t *testing.T) {
	srv := listenLocal(t)
	const addr = "192.0.2.3:7"
	srv.mu.Lock()
	a := srv.open(addr, addr+"-a")
	b := srv.open(addr, addr+"-b")
	srv.mu.Unlock()
	t.Cleanup(func() {
		a.cancel()
		b.cancel()
	})
	srv.prove(b, false)
	srv.prove(a, false)
	srv.mu.Lock()
	owner, knocks, queue := srv.sessions[addr], len(srv.knocks), a.rtpCh != nil
	srv.mu.Unlock()
	if owner != b || knocks != 0 || queue || a.ctx.Err() != context.Canceled || b.ctx.Err() != nil {
		t.Fatalf("b answered first, then a: the owner is b %v, %d knocks left, a has a queue %v, a's handshake %v, b's %v",
			owner == b, knocks, queue, a.ctx.Err(), b.ctx.Err())
	}
	if s, k, p := srv.census(); s != 1 || k != 0 || p != 1 {
		t.Fatalf("%d sessions, %d knocking, %d pending; want b pending alone", s, k, p)
	}
}

// The same first hello again is answered with the cookie again — the very
// datagram, so that an answer to either copy is good. pion says it once.
func TestTheCookieIsSaidAgainToTheSameHello(t *testing.T) {
	srv := listenLocal(t)
	uc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = uc.Close() })
	hello := anotherHello(t)
	var said [2][]byte
	for i := range said {
		hello[10] = byte(i) // the record's own sequence number, as a retransmission moves it
		if _, err := uc.WriteTo(hello, srv.Addr()); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 2048)
		_ = uc.SetReadDeadline(time.Now().Add(3 * time.Second))
		n, _, err := uc.ReadFrom(buf)
		if err != nil {
			t.Fatalf("hello %d of 2: nothing came back: %v", i+1, err)
		}
		said[i] = buf[:n]
	}
	if !isCookie(said[0]) || !bytes.Equal(said[0], said[1]) {
		t.Fatalf("the answers to one hello sent twice: a cookie %v, the same datagram %v", isCookie(said[0]), bytes.Equal(said[0], said[1]))
	}
	if s, k, p := srv.census(); s != 1 || k != 1 || p != 0 {
		t.Fatalf("one hello sent twice: %d sessions, %d knocking, %d pending; want one knock", s, k, p)
	}
}

// loseFirst never hands its client the first datagram sent to it.
type loseFirst struct {
	net.PacketConn
	n *atomic.Int64
}

func (c loseFirst) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		n, a, err := c.PacketConn.ReadFrom(b)
		if err == nil && c.n.Add(1) == 1 {
			continue
		}
		return n, a, err
	}
}

// The cookie lost on its way costs the client its retransmission's second, not
// the handshake.
func TestALostCookieDoesNotLoseTheHandshake(t *testing.T) {
	srv := listenLocal(t)
	uc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = uc.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), HandshakeTimeout)
	defer cancel()
	client, err := Client(ctx, loseFirst{uc, new(atomic.Int64)}, srv.Addr())
	if err != nil {
		t.Fatalf("the client's handshake, the server's first datagram lost: %v", err)
	}
	server, err := srv.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	talk(t, client, server)
}

// A hello pion cannot read was sent no cookie, and is sent none when it comes
// again.
func TestNoCookieNothingSaidAgain(t *testing.T) {
	srv := listenLocal(t)
	uc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = uc.Close() })
	// The real hello goes last: its cookie comes back behind anything the two shapes were sent.
	for _, b := range [][]byte{forgedHello(), forgedHello(), anotherHello(t)} {
		if _, err := uc.WriteTo(b, srv.Addr()); err != nil {
			t.Fatal(err)
		}
	}
	buf := make([]byte, 2048)
	_ = uc.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, _, err := uc.ReadFrom(buf)
	if err != nil || !isCookie(buf[:n]) {
		t.Fatalf("the first thing the server sent: %d bytes, a cookie %v, %v; want the real hello's cookie", n, isCookie(buf[:n]), err)
	}
	_ = uc.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if n, _, err := uc.ReadFrom(buf); err == nil {
		t.Fatalf("a second datagram from the server, %d bytes: something was said to a shape", n)
	}
}

// cookies counts the cookie datagrams its client is sent.
type cookies struct {
	net.PacketConn
	n *atomic.Int64
}

func (c cookies) ReadFrom(b []byte) (int, net.Addr, error) {
	n, a, err := c.PacketConn.ReadFrom(b)
	if err == nil && isCookie(b[:n]) {
		c.n.Add(1)
	}
	return n, a, err
}

// A handshake that loses nothing is sent its cookie once: the hello that brings
// the cookie back is not a first hello, and nothing is said again to it.
func TestACleanHandshakeHearsTheCookieOnce(t *testing.T) {
	srv := listenLocal(t)
	uc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = uc.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), HandshakeTimeout)
	defer cancel()
	heard := new(atomic.Int64)
	client, err := Client(ctx, cookies{uc, heard}, srv.Addr())
	if err != nil {
		t.Fatal(err)
	}
	server, err := srv.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := server.Write([]byte("down")); err != nil { // behind anything the handshake had the server send
		t.Fatal(err)
	}
	buf := make([]byte, 1600)
	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	if n, err := client.Read(buf); err != nil || string(buf[:n]) != "down" {
		t.Fatalf("the client read %q, %v", buf[:n], err)
	}
	if got := heard.Load(); got != 1 {
		t.Fatalf("the client was sent %d cookie datagrams in a handshake that lost nothing; want 1", got)
	}
}
