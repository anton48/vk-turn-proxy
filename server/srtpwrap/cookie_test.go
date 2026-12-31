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

func (s *Server) census() (sessions, pending int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.sessions), len(s.pending)
}

// shape: sixty bytes that pass the listener's first look at a ClientHello and
// are none.
func shape() []byte {
	b := make([]byte, 60)
	copy(b, []byte{22, 0xfe, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 47, 1})
	return b
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); !cond(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("never: %s", what)
		}
	}
}

func socket(t *testing.T) *net.UDPConn {
	t.Helper()
	uc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = uc.Close() })
	return uc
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

// aHello: the first hello of a real handshake that is nobody's here.
func aHello(t *testing.T) []byte {
	t.Helper()
	c := firstDatagram{socket(t), make(chan []byte, 1)}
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

func isCookieDatagram(b []byte) bool { return len(b) == 48 && b[0] == 22 && b[13] == 3 }

// cookieFrom sends hello from uc and returns the cookie the listener answers it with.
func cookieFrom(t *testing.T, uc *net.UDPConn, srv *Server, hello []byte) []byte {
	t.Helper()
	if _, err := uc.WriteTo(hello, srv.Addr()); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2048)
	_ = uc.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, _, err := uc.ReadFrom(buf)
	_ = uc.SetReadDeadline(time.Time{})
	if err != nil || !isCookieDatagram(buf[:n]) {
		t.Fatalf("the listener's answer to a hello: %d bytes, a cookie datagram %v, %v", n, isCookieDatagram(buf[:n]), err)
	}
	return append([]byte(nil), buf[28:48]...)
}

// quiet: nothing more has been sent to uc. A datagram on its way over the
// loopback is there in a millisecond; three hundred are waited for one.
func quiet(t *testing.T, uc *net.UDPConn, when string) {
	t.Helper()
	buf := make([]byte, 2048)
	_ = uc.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	n, _, err := uc.ReadFrom(buf)
	_ = uc.SetReadDeadline(time.Time{})
	if err == nil {
		t.Fatalf("%s: one datagram more from the listener, %d bytes, a cookie datagram %v", when, n, isCookieDatagram(buf[:n]))
	}
}

// withCookie: the hello as its client sends it again with a cookie — the
// message and the record numbered seq.
func withCookie(hello, cookie []byte, seq byte) []byte {
	at := 60 + int(hello[59])
	b := append([]byte(nil), hello[:at]...)
	b = append(b, byte(len(cookie)))
	b = append(b, cookie...)
	b = append(b, hello[at+1+int(hello[at]):]...)
	grow := len(cookie) - int(hello[at])
	add := func(i, n int) {
		v := 0
		for k := 0; k < n; k++ {
			v = v<<8 | int(b[i+k])
		}
		v += grow
		for k := n - 1; k >= 0; k-- {
			b[i+k] = byte(v)
			v >>= 8
		}
	}
	add(11, 2) // the record's length
	add(14, 3) // the message's
	add(22, 3) // the fragment's
	b[17], b[18], b[10] = 0, seq, seq
	return b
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

// dial runs a client's handshake over conn and returns both ends.
func dial(t *testing.T, srv *Server, conn net.PacketConn, what string) (client, server net.Conn) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), HandshakeTimeout)
	defer cancel()
	client, err := Client(ctx, conn, srv.Addr())
	if err != nil {
		t.Fatalf("the client's handshake, %s: %v", what, err)
	}
	server, err = srv.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return client, server
}

// A hello is told its cookie — the same hello again, the same cookie — and
// nothing is kept for it.
func TestAHelloIsToldItsCookieAndNothingIsKept(t *testing.T) {
	srv := listenLocal(t)
	uc := socket(t)
	hello := aHello(t)
	first := cookieFrom(t, uc, srv, hello)
	hello[10]++ // a retransmission: the record's number moves on
	if again := cookieFrom(t, uc, srv, hello); !bytes.Equal(first, again) {
		t.Fatal("the same hello again was told another cookie")
	}
	if other := cookieFrom(t, socket(t), srv, hello); bytes.Equal(first, other) {
		t.Fatal("another address was told the same cookie")
	}
	if s, p := srv.census(); s != 0 || p != 0 {
		t.Fatalf("three hellos answered: %d sessions, %d pending; want nothing kept", s, p)
	}
}

// What is no whole ClientHello is told nothing.
func TestAShapeThatIsNoHelloIsToldNothing(t *testing.T) {
	srv := listenLocal(t)
	uc := socket(t)
	hello := aHello(t)
	half := append([]byte(nil), hello[:len(hello)-10]...) // its lengths say more than there is
	stub := append([]byte(nil), hello[:20]...)            // a hello's first twenty bytes, a whole record by its own length
	stub[11], stub[12] = 0, byte(len(stub)-13)
	piece := append([]byte(nil), hello...)
	piece[21] = 1 // a fragment: it begins one byte into its message
	part := append([]byte(nil), hello...)
	part[24]-- // a fragment: it holds one byte less than its message
	over := append([]byte(nil), hello...)
	over[60+int(hello[59])] = 200 // its cookie's length says more than the hello holds
	for _, b := range [][]byte{shape(), half, stub, piece, part, over, shape()} {
		if _, err := uc.WriteTo(b, srv.Addr()); err != nil {
			t.Fatal(err)
		}
	}
	// The real hello goes last: its cookie comes back behind anything the seven were sent.
	cookieFrom(t, uc, srv, hello)
	quiet(t, uc, "two shapes, a cut hello, a stub, two fragments, an overlong cookie and a hello")
	if s, p := srv.census(); s != 0 || p != 0 {
		t.Fatalf("%d sessions, %d pending; want none", s, p)
	}
}

// The hello that brings the cookie back opens the session, and pion goes on
// from it numbered as every client of ours has always been answered: the
// ServerHello is message 1 in record 1.
func TestTheCookieBroughtBackOpensTheSession(t *testing.T) {
	srv := listenLocal(t)
	uc := socket(t)
	hello := aHello(t)
	cookie := cookieFrom(t, uc, srv, hello)
	if _, err := uc.WriteTo(withCookie(hello, cookie, 1), srv.Addr()); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2048)
	_ = uc.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, _, err := uc.ReadFrom(buf)
	if err != nil || n < 19 || buf[0] != 22 || buf[13] != 2 || buf[18] != 1 || buf[10] != 1 {
		t.Fatalf("behind the hello with its cookie: %d bytes, %v; record type %d number %d, message type %d number %d — want a ServerHello, message 1 in record 1",
			n, err, buf[0], buf[10], buf[13], buf[18])
	}
	if s, p := srv.census(); s != 1 || p != 1 {
		t.Fatalf("%d sessions, %d pending; want the one, pending", s, p)
	}
}

// A hello numbered as a later one with no cookie of this address under a
// living key is nobody's: it opens nothing and is told nothing — an answer
// would reach a client in the middle of its handshake.
func TestALaterHelloWithNoCookieOfOursIsNobodys(t *testing.T) {
	srv := listenLocal(t)
	uc := socket(t)
	hello := aHello(t)
	elsewhere := cookieFrom(t, socket(t), srv, hello) // a good cookie — of another address
	for _, b := range [][]byte{
		withCookie(hello, nil, 1),
		withCookie(hello, make([]byte, 20), 1),
		withCookie(hello, elsewhere, 1),
		withCookie(hello, elsewhere[:19], 1),
	} {
		if _, err := uc.WriteTo(b, srv.Addr()); err != nil {
			t.Fatal(err)
		}
	}
	cookieFrom(t, uc, srv, hello) // a first hello, last: behind anything the four were sent
	quiet(t, uc, "four later hellos with no cookie of ours, and a first hello")
	if s, p := srv.census(); s != 0 || p != 0 {
		t.Fatalf("%d sessions, %d pending; want none", s, p)
	}
}

// A first hello that carries a cookie — a good one — is a first hello: told
// its cookie, opening nothing.
func TestAFirstHelloOpensNothingWhateverItCarries(t *testing.T) {
	srv := listenLocal(t)
	uc := socket(t)
	hello := aHello(t)
	cookie := cookieFrom(t, uc, srv, hello)
	if again := cookieFrom(t, uc, srv, withCookie(hello, cookie, 0)); !bytes.Equal(again, cookie) {
		t.Fatal("a first hello with its cookie in it was told another cookie")
	}
	if s, p := srv.census(); s != 0 || p != 0 {
		t.Fatalf("%d sessions, %d pending; want none", s, p)
	}
}

// age makes the listener's newer key d older than it is.
func age(srv *Server, d time.Duration) {
	srv.mu.Lock()
	srv.keyAt = srv.keyAt.Add(-d)
	srv.mu.Unlock()
}

// A cookie is good under the key it was made with and under the next one, and
// no longer: behind two turns, or one turn of a listener that had been quiet
// for two lives, the hello that brings it is nobody's.
func TestTheCookiesKeyTurnsOver(t *testing.T) {
	opened := func(t *testing.T, turn func(srv *Server)) (bool, []byte, []byte) {
		srv := listenLocal(t)
		uc := socket(t)
		hello := aHello(t)
		cookie := cookieFrom(t, uc, srv, hello)
		turn(srv)
		if _, err := uc.WriteTo(withCookie(hello, cookie, 1), srv.Addr()); err != nil {
			t.Fatal(err)
		}
		// A first hello from another address, last: once it is answered the demux has had the one before it.
		cookieFrom(t, socket(t), srv, hello)
		s, _ := srv.census()
		now := cookie
		if s == 0 {
			now = cookieFrom(t, uc, srv, hello)
		}
		return s == 1, cookie, now
	}
	if ok, _, _ := opened(t, func(*Server) {}); !ok {
		t.Fatal("under the key it was made with a cookie opened nothing")
	}
	if ok, _, _ := opened(t, func(srv *Server) { age(srv, cookieKeyLife) }); !ok {
		t.Fatal("behind one turn of the key a cookie opened nothing")
	}
	twice := func(srv *Server) {
		age(srv, cookieKeyLife)
		cookieFrom(t, socket(t), srv, aHello(t)) // a hello turns the key
		age(srv, cookieKeyLife)
	}
	if ok, was, now := opened(t, twice); ok || bytes.Equal(was, now) {
		t.Fatalf("behind two turns of the key: the old cookie opened a session %v, the address is told the same cookie %v", ok, bytes.Equal(was, now))
	}
	// A key that has turned stands for its life: the hellos behind the turn do not turn it again.
	stands := func(srv *Server) {
		age(srv, cookieKeyLife)
		for i := 0; i < 3; i++ {
			cookieFrom(t, socket(t), srv, aHello(t))
		}
	}
	if ok, _, _ := opened(t, stands); !ok {
		t.Fatal("behind one turn of the key and three hellos more a cookie opened nothing")
	}
	// A key turned late in its life — the hello that turns it came a second
	// before the next beat — is the one before from that beat on, not for a
	// life behind the late hello: the cookie is not taken half a life later.
	late := func(srv *Server) {
		age(srv, 2*cookieKeyLife-time.Second)
		cookieFrom(t, socket(t), srv, aHello(t)) // a hello turns the key
		age(srv, cookieKeyLife/2)
	}
	if ok, was, now := opened(t, late); ok || bytes.Equal(was, now) {
		t.Fatalf("a cookie two and a half lives old, its key turned late: opened %v, the same cookie again %v", ok, bytes.Equal(was, now))
	}
	// A listener that was quiet for many lives is on its beat again with the
	// first hello that comes: the next ones do not turn the key under it.
	quietLong := func() bool {
		srv := listenLocal(t)
		age(srv, 5*cookieKeyLife)
		uc := socket(t)
		hello := aHello(t)
		cookie := cookieFrom(t, uc, srv, hello)
		for i := 0; i < 3; i++ {
			cookieFrom(t, socket(t), srv, hello)
		}
		if _, err := uc.WriteTo(withCookie(hello, cookie, 1), srv.Addr()); err != nil {
			t.Fatal(err)
		}
		cookieFrom(t, socket(t), srv, hello) // a hello, last: answered behind it
		s, _ := srv.census()
		return s == 1
	}
	if !quietLong() {
		t.Fatal("behind five quiet lives a cookie and three hellos more: the cookie opened nothing")
	}
	if ok, was, now := opened(t, func(srv *Server) { age(srv, 2*cookieKeyLife) }); ok || bytes.Equal(was, now) {
		t.Fatalf("behind one turn of a listener quiet for two lives: the old cookie opened a session %v, the same cookie told %v", ok, bytes.Equal(was, now))
	}
}

// gate lets a client's first pass datagrams through and holds the rest until
// release: a handshake stopped where the test wants it.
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

type dialled struct {
	client net.Conn
	err    error
}

// dialBehind starts a client's handshake over g and returns where its result will be.
func dialBehind(srv *Server, g *gate) (context.Context, <-chan dialled, context.CancelFunc) {
	ctx, cancel := context.WithTimeout(context.Background(), HandshakeTimeout)
	done := make(chan dialled, 1)
	go func() {
		c, err := Client(ctx, g, srv.Addr())
		done <- dialled{c, err}
	}()
	return ctx, done, cancel
}

func finish(t *testing.T, srv *Server, ctx context.Context, g *gate, done <-chan dialled, what string) {
	t.Helper()
	g.release()
	d := <-done
	if d.err != nil {
		t.Fatalf("the client's handshake, %s: %v", what, d.err)
	}
	server, err := srv.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	talk(t, d.client, server)
}

// A handshake that has brought its cookie back is past the hellos: twice as
// many of them as the pending may be arrive while it stands still, they open
// nothing, and it finishes.
func TestAPendingHandshakeIsPastTheHellos(t *testing.T) {
	srv := listenLocal(t)
	g := &gate{PacketConn: socket(t), pass: 2} // the hello, and the hello with the cookie
	ctx, done, cancel := dialBehind(srv, g)
	defer cancel()
	waitFor(t, "the client's session, pending", func() bool { s, p := srv.census(); return s == 1 && p == 1 })
	strangers(t, srv, 2*maxPending, aHello(t))
	if s, p := srv.census(); s != 1 || p != 1 {
		t.Fatalf("behind %d hellos: %d sessions, %d pending; want the client's alone", 2*maxPending, s, p)
	}
	finish(t, srv, ctx, g, done, "let go behind the hellos")
}

// Those who brought their cookies back are bounded too, and give way among
// themselves.
func TestThePendingGiveWayAmongThemselves(t *testing.T) {
	srv := listenLocal(t)
	var all []*serverSession
	srv.mu.Lock()
	for i := 0; i <= maxPending; i++ {
		all = append(all, srv.open(fmt.Sprintf("192.0.2.1:%d", 10000+i), 1, 1))
	}
	srv.mu.Unlock()
	t.Cleanup(func() {
		for _, sess := range all {
			sess.cancel()
		}
	})
	if s, p := srv.census(); s != maxPending || p != maxPending {
		t.Fatalf("%d opened one by one: %d sessions, %d pending; want %d", maxPending+1, s, p, maxPending)
	}
	if all[0].ctx.Err() != context.Canceled || all[1].ctx.Err() != nil {
		t.Fatalf("the oldest's handshake: %v, the next one's: %v; want the oldest ended alone", all[0].ctx.Err(), all[1].ctx.Err())
	}
}

// primed hands its client one datagram before anything its socket holds.
type primed struct {
	net.PacketConn
	first []byte
	given *atomic.Bool
}

func (c primed) ReadFrom(b []byte) (int, net.Addr, error) {
	if c.given.CompareAndSwap(false, true) {
		return copy(b, c.first), c.PacketConn.LocalAddr(), nil
	}
	return c.PacketConn.ReadFrom(b)
}

// What came from the client's very address before the client's own hello costs
// the client nothing: a shape is told nothing, and the answer to a stranger's
// hello — handed to the client first, as if it had been waiting on its socket —
// is a good cookie of that address.
func TestAStrangersHelloBeforeTheClientsSpoilsNothing(t *testing.T) {
	t.Run("a shape", func(t *testing.T) {
		srv := listenLocal(t)
		uc := socket(t)
		if _, err := uc.WriteTo(shape(), srv.Addr()); err != nil {
			t.Fatal(err)
		}
		c, s := dial(t, srv, uc, "a shape from its address before it")
		talk(t, c, s)
	})
	t.Run("another handshake's hello, its answer handed to the client", func(t *testing.T) {
		srv := listenLocal(t)
		uc := socket(t)
		if _, err := uc.WriteTo(aHello(t), srv.Addr()); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 2048)
		_ = uc.SetReadDeadline(time.Now().Add(3 * time.Second))
		n, _, err := uc.ReadFrom(buf)
		_ = uc.SetReadDeadline(time.Time{})
		if err != nil || !isCookieDatagram(buf[:n]) {
			t.Fatalf("the answer to the stranger's hello: %d bytes, %v", n, err)
		}
		c, s := dial(t, srv, primed{uc, buf[:n], new(atomic.Bool)}, "the answer to a stranger's hello handed to it first")
		talk(t, c, s)
	})
}

// What comes from the client's address while it has still to bring its cookie
// back ends nothing: later hellos with no cookie of ours, a shape, another
// handshake's first hello.
func TestHellosBesideTheClientsEndNothing(t *testing.T) {
	srv := listenLocal(t)
	uc := socket(t)
	g := &gate{PacketConn: uc, pass: 1}
	ctx, done, cancel := dialBehind(srv, g)
	defer cancel()
	waitFor(t, "the client has its cookie and tries to bring it back", func() bool { return g.tried() >= 2 })
	other := aHello(t)
	for _, b := range [][]byte{withCookie(other, nil, 1), withCookie(other, make([]byte, 20), 1), shape(), other} {
		if _, err := uc.WriteTo(b, srv.Addr()); err != nil {
			t.Fatal(err)
		}
	}
	finish(t, srv, ctx, g, done, "four strangers' datagrams from its address beside it")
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
// the handshake: a first hello is told its cookie as often as it comes.
func TestALostCookieDoesNotLoseTheHandshake(t *testing.T) {
	srv := listenLocal(t)
	c, s := dial(t, srv, loseFirst{socket(t), new(atomic.Int64)}, "the listener's first datagram lost")
	talk(t, c, s)
}

// cookies counts the cookie datagrams its client is sent.
type cookies struct {
	net.PacketConn
	n *atomic.Int64
}

func (c cookies) ReadFrom(b []byte) (int, net.Addr, error) {
	n, a, err := c.PacketConn.ReadFrom(b)
	if err == nil && isCookieDatagram(b[:n]) {
		c.n.Add(1)
	}
	return n, a, err
}

// A handshake that loses nothing is one cookie exchange: the client is sent
// its cookie once, and the session begins at its second hello.
func TestACleanHandshakeIsOneCookieExchange(t *testing.T) {
	srv := listenLocal(t)
	heard := new(atomic.Int64)
	client, server := dial(t, srv, cookies{socket(t), heard}, "nothing lost")
	if _, err := server.Write([]byte("down")); err != nil { // behind anything the handshake had the listener send
		t.Fatal(err)
	}
	buf := make([]byte, 1600)
	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	if n, err := client.Read(buf); err != nil || string(buf[:n]) != "down" {
		t.Fatalf("the client read %q, %v", buf[:n], err)
	}
	seq := -1
	srv.mu.Lock()
	for _, sess := range srv.sessions {
		seq = sess.seq
	}
	srv.mu.Unlock()
	if got := heard.Load(); got != 1 || seq != 1 {
		t.Fatalf("a handshake that lost nothing: %d cookie datagrams to the client, the session begun at hello %d; want 1 and 1", got, seq)
	}
}

// From an address that has brought no cookie back only a hello is heard: media,
// other handshake records and alerts are neither kept, nor counted as a full
// queue's drops, nor told.
func TestOnlyAHelloIsHeardFromAnAddressWithNoSession(t *testing.T) {
	srv := listenLocal(t)
	lines := captureLog(t)
	QueueStats() // read and reset
	uc := socket(t)
	media := make([]byte, 40)
	media[0], media[1] = 0x80, PayloadType
	later := shape()
	later[13] = 16 // a ClientKeyExchange's type: a handshake record that is no hello
	alert := []byte{21, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 2, 40}
	for i := 0; i < 200; i++ {
		for _, b := range [][]byte{media, later, alert} {
			_, _ = uc.WriteTo(b, srv.Addr())
		}
	}
	cookieFrom(t, uc, srv, aHello(t)) // a hello, last: behind the six hundred
	quiet(t, uc, "six hundred datagrams that are no hello, and a hello")
	peak, drops, dtls, _ := QueueStats()
	if s, p := srv.census(); s != 0 || p != 0 || peak != 0 || drops != 0 || dtls != 0 || lines.count() != 0 {
		t.Fatalf("six hundred datagrams that are no hello: %d sessions, %d pending, queue peak %d, drops %d and %d, %d lines of log; want nothing", s, p, peak, drops, dtls, lines.count())
	}
}

// Handshakes that run out behind their cookies are told within the budget; the
// rest are counted; a closed listener tells nothing.
func TestFailedHandshakesAreToldWithinABudget(t *testing.T) {
	srv := listenLocal(t)
	srv.mu.Lock()
	srv.patience = 300 * time.Millisecond
	srv.mu.Unlock()
	srv.unfinished.mu.Lock()
	srv.unfinished.budget, srv.unfinished.every = 3, time.Hour
	srv.unfinished.mu.Unlock()
	lines := captureLog(t)
	hello := aHello(t)
	for i := 0; i < 10; i++ {
		uc := socket(t)
		if _, err := uc.WriteTo(withCookie(hello, cookieFrom(t, uc, srv, hello), 1), srv.Addr()); err != nil {
			t.Fatal(err)
		}
	}
	// A first hello from an eleventh address, last: once it is answered all ten sessions have been opened.
	cookieFrom(t, socket(t), srv, hello)
	waitFor(t, "the ten handshakes run out", func() bool { s, _ := srv.census(); return s == 0 })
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
		t.Fatal("a closed listener still tells of handshakes")
	}
}
