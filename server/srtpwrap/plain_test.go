package srtpwrap

import (
	"bytes"
	"context"
	"net"
	"sync"
	"testing"
	"time"
)

// rec: one DTLS 1.2 record.
func rec(typ byte, epoch uint16, seq uint64, body ...byte) []byte {
	b := []byte{typ, 0xfe, 0xfd, byte(epoch >> 8), byte(epoch), byte(seq >> 40), byte(seq >> 32), byte(seq >> 24), byte(seq >> 16), byte(seq >> 8), byte(seq),
		byte(len(body) >> 8), byte(len(body))}
	return append(b, body...)
}

func cat(rs ...[]byte) []byte {
	var b []byte
	for _, r := range rs {
		b = append(b, r...)
	}
	return b
}

var (
	fatalAlert = []byte{2, 40}
	closeAlert = []byte{1, 0}
	helloPiece = []byte{1, 0, 0, 1, 0, 9, 0, 0, 0, 0, 0, 1, 7} // one byte of a ClientHello, message 9
)

// Of a datagram that comes behind the handshake the plain records that are no
// handshake message are cut out, wherever they stand, and the rest is heard as
// it was sent; a datagram pion would not take apart is not heard at all.
func TestWhatIsHeardBehindTheHandshake(t *testing.T) {
	hs0 := rec(22, 0, 7, helloPiece...)
	hs1 := rec(22, 1, 8, 9, 9, 9, 9)        // an encrypted handshake message (a Finished sent again)
	bye1 := rec(21, 1, 9, 5, 5, 5, 5, 5, 5) // an encrypted alert: the peer's goodbye
	app1 := rec(23, 1, 10, 1, 2, 3)
	for _, c := range []struct {
		name     string
		in, want []byte
	}{
		{"a plain fatal alert alone", rec(21, 0, 1, fatalAlert...), nil},
		{"a plain close_notify alone", rec(21, 0, 1, closeAlert...), nil},
		{"a plain alert behind a handshake message", cat(hs0, rec(21, 0, 2, fatalAlert...)), hs0},
		{"a plain alert before a handshake message", cat(rec(21, 0, 2, fatalAlert...), hs0), hs0},
		{"a plain alert between two", cat(hs0, rec(21, 0, 2, closeAlert...), hs1), cat(hs0, hs1)},
		{"plain application data", cat(hs0, rec(23, 0, 3, 'x')), hs0},
		{"a plain change-cipher-spec, right or wrong", cat(rec(20, 0, 4, 1), rec(20, 0, 5, 2), hs1), hs1},
		{"a plain record of an unknown type", cat(rec(30, 0, 6, 'x'), bye1), bye1},
		{"the encrypted goodbye", bye1, bye1},
		{"encrypted records of every kind", cat(hs1, app1, bye1, rec(20, 1, 11, 1)), cat(hs1, app1, bye1, rec(20, 1, 11, 1))},
		{"a plain handshake message alone", hs0, hs0},
		{"a record cut short", hs0[:len(hs0)-1], nil},
		{"a record and a piece of a header", cat(hs0, bye1[:9]), nil},
		{"a header with nothing behind it", rec(21, 0, 1), nil},
	} {
		in := append([]byte(nil), c.in...)
		if got := afterHandshake(in); !bytes.Equal(got, c.want) {
			t.Errorf("%s: %d bytes are heard of %d, %d should be", c.name, len(got), len(c.in), len(c.want))
		}
	}
}

// Behind the handshake a plain record ends nothing — neither the session of
// the side it is sent to nor, by the fatal alert pion would answer it with,
// the other's — whichever side it is sent to and wherever it stands in its
// datagram.
func TestNoPlainRecordEndsASession(t *testing.T) {
	sent := [][]byte{
		rec(21, 0, 1000, fatalAlert...),
		rec(21, 0, 1001, closeAlert...),
		cat(rec(22, 0, 1002, helloPiece...), rec(21, 0, 1003, fatalAlert...)),
		cat(rec(20, 0, 1004, 1), rec(21, 0, 1005, closeAlert...)),
		rec(23, 0, 1006, 'x'),
		cat(rec(22, 0, 1007, helloPiece...), rec(23, 0, 1008, 'x')),
		rec(20, 0, 1009, 2),
		rec(30, 0, 1010, 'x'),
		rec(21, 0, 1011, 2),
	}
	for _, to := range []string{"the server", "the client"} {
		srv := listenLocal(t)
		uc := socket(t)
		client, server := dial(t, srv, uc, to)
		for _, d := range sent {
			var err error
			if to == "the server" {
				_, err = uc.WriteTo(d, srv.Addr())
			} else {
				_, err = srv.raw.WriteTo(d, uc.LocalAddr())
			}
			if err != nil {
				t.Fatal(err)
			}
		}
		time.Sleep(200 * time.Millisecond) // what pion does with a record it hears, it does in its own time
		buf := make([]byte, 1600)
		if _, err := client.Write([]byte("up")); err != nil {
			t.Fatalf("plain records sent to %s: the client cannot write: %v", to, err)
		}
		_ = server.SetReadDeadline(time.Now().Add(2 * time.Second))
		if n, err := server.Read(buf); err != nil || string(buf[:n]) != "up" {
			t.Fatalf("plain records sent to %s: the server's session is over (%v)", to, err)
		}
		if _, err := server.Write([]byte("dn")); err != nil {
			t.Fatalf("plain records sent to %s: the server cannot write: %v", to, err)
		}
		_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
		if n, err := client.Read(buf); err != nil || string(buf[:n]) != "dn" {
			t.Fatalf("plain records sent to %s: the client's session is over (%v)", to, err)
		}
	}
}

// lastFlightLost loses the first datagram a client's socket is sent that
// begins with a change-cipher-spec: the server's last flight.
type lastFlightLost struct {
	net.PacketConn
	mu   sync.Mutex
	lost int
}

func (c *lastFlightLost) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		n, a, err := c.PacketConn.ReadFrom(b)
		if err == nil && n > 0 && b[0] == 20 {
			c.mu.Lock()
			first := c.lost == 0
			c.lost++
			c.mu.Unlock()
			if first {
				continue
			}
		}
		return n, a, err
	}
}

// A client that did not get the server's last flight sends its own again —
// plain handshake messages, a plain change-cipher-spec, its Finished — and by
// then the server's handshake is done: what is cut out of that datagram must
// leave the rest to be heard, or the client never learns that it is through.
func TestAFlightSentAgainIsStillAnswered(t *testing.T) {
	srv := listenLocal(t)
	c := &lastFlightLost{PacketConn: socket(t)}
	client, server := dial(t, srv, c, "the server's last flight lost")
	c.mu.Lock()
	lost := c.lost
	c.mu.Unlock()
	if lost < 2 {
		t.Fatalf("the server's last flight came %d times: it was not lost and sent again", lost)
	}
	talk(t, client, server)
}

// Media that comes before the handshake is done waits in a few places, not in
// a whole queue: whoever has a cookie could fill maxPending of those.
func TestMediaBeforeTheHandshakeIsDoneWaitsInAFewPlaces(t *testing.T) {
	srv := listenLocal(t)
	hello := aHello(t)
	uc := socket(t)
	cookie := cookieFrom(t, uc, srv, hello)
	if _, err := uc.WriteTo(withCookie(hello, cookie, 1), srv.Addr()); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the session of the hello that brought its cookie back", func() bool { _, p := srv.census(); return p == 1 })
	QueueStats()
	media := make([]byte, 1200)
	media[0] = 0x80
	const n = 3 * earlyRTP
	for i := 0; i < n; i++ {
		if _, err := uc.WriteTo(media, srv.Addr()); err != nil {
			t.Fatal(err)
		}
	}
	cookieFrom(t, socket(t), srv, hello) // a hello, last: answered behind all of them
	srv.mu.Lock()
	held := len(srv.pending[0].rtpCh)
	srv.mu.Unlock()
	if _, drops, _, _ := QueueStats(); held != earlyRTP || drops != n-earlyRTP {
		t.Fatalf("%d media packets before the handshake is done: %d wait and %d are counted dropped, want %d and %d", n, held, drops, earlyRTP, n-earlyRTP)
	}

	// A session whose handshake is done has its whole queue.
	client, server := connect(t, srv)
	talk(t, client, server)
	for i := 0; i < n; i++ {
		if _, err := client.Write([]byte("more")); err != nil {
			t.Fatal(err)
		}
	}
	key := client.(*wrappedConn).underlay.LocalAddr().String()
	waitFor(t, "the media of a session whose handshake is done", func() bool {
		srv.mu.Lock()
		defer srv.mu.Unlock()
		return len(srv.sessions[key].rtpCh) == n
	})
}

// Close ends the handshakes that are not done too: each stood on to its own
// end, a second or ten behind the listener.
func TestCloseEndsTheUnfinishedToo(t *testing.T) {
	srv := listenLocal(t)
	hello := aHello(t)
	uc := socket(t)
	cookie := cookieFrom(t, uc, srv, hello)
	if _, err := uc.WriteTo(withCookie(hello, cookie, 1), srv.Addr()); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the session of the hello that brought its cookie back", func() bool { _, p := srv.census(); return p == 1 })
	srv.mu.Lock()
	sess := srv.pending[0]
	srv.mu.Unlock()
	_ = srv.Close()
	if err := sess.ctx.Err(); err != context.Canceled {
		t.Fatalf("behind Close an unfinished handshake's context says %v", err)
	}
	waitFor(t, "the unfinished handshake's leaving", func() bool { s, p := srv.census(); return s == 0 && p == 0 })
}

// Once Close has begun nothing is opened and nothing is published: a hello
// with its cookie opens no session, and a handshake that ends well in that
// moment is closed, not handed out.
func TestNothingBeginsBehindClose(t *testing.T) {
	begin := func(t *testing.T) *Server { // Close's first step, and no more: the socket still reads
		srv, err := Listen(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = srv.raw.Close() })
		return srv
	}
	srv := begin(t)
	hello := aHello(t)
	uc := socket(t)
	cookie := cookieFrom(t, uc, srv, hello)
	close(srv.closed)
	if _, err := uc.WriteTo(withCookie(hello, cookie, 1), srv.Addr()); err != nil {
		t.Fatal(err)
	}
	cookieFrom(t, socket(t), srv, hello) // a hello, last: answered behind it
	if s, p := srv.census(); s != 0 || p != 0 {
		t.Fatalf("a hello with its cookie behind the beginning of Close: %d sessions, %d pending", s, p)
	}

	for i := 0; i < 8; i++ { // without the rule the session went one of two ways, by chance
		srv := begin(t)
		g := &gate{PacketConn: socket(t), pass: 2} // the hello, and the hello with the cookie
		ctx, done, cancel := dialBehind(srv, g)
		waitFor(t, "the session of the hello that brought its cookie back", func() bool { s, p := srv.census(); return s == 1 && p == 1 })
		close(srv.closed)
		g.release()
		select {
		case d := <-done:
			if d.err != nil {
				t.Fatalf("the client's handshake: %v", d.err)
			}
			wantEnd(t, "a client whose handshake ended behind the beginning of Close", d.client)
		case <-ctx.Done():
			t.Fatal("the client's handshake did not end")
		}
		cancel()
		waitFor(t, "the session's leaving", func() bool { s, _ := srv.census(); return s == 0 })
	}
}

// Behind Close nothing is accepted either: the sessions that finished before
// it and still wait in the listener's queue were closed by it, and Accept took
// them or the closed listener by the select's chance — every other time.
func TestNothingIsAcceptedBehindClose(t *testing.T) {
	srv := listenLocal(t)
	const n = 8 // a wrong Accept hands out each of them with one chance in two
	ctx, cancel := context.WithTimeout(context.Background(), HandshakeTimeout)
	defer cancel()
	for i := 0; i < n; i++ {
		client, err := Client(ctx, socket(t), srv.Addr())
		if err != nil {
			t.Fatalf("the client's handshake: %v", err)
		}
		t.Cleanup(func() { _ = client.Close() })
	}
	waitFor(t, "the finished sessions waiting to be accepted", func() bool { return len(srv.out) == n })
	_ = srv.Close()
	for i := 0; i < n; i++ {
		if c, err := srv.Accept(ctx); err != net.ErrClosed {
			t.Fatalf("Accept %d behind Close: a connection %v, the error %v", i+1, c != nil, err)
		}
	}
}

// numbered notes the first record of every datagram a client's socket sends
// and is sent, and may lose the first it is sent.
type numbered struct {
	net.PacketConn
	mu      sync.Mutex
	lose    int
	in, out [][]byte
}

func (c *numbered) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		n, a, err := c.PacketConn.ReadFrom(b)
		if err != nil {
			return n, a, err
		}
		c.mu.Lock()
		lost := c.lose > 0
		if lost {
			c.lose--
		} else {
			c.in = append(c.in, append([]byte(nil), b[:n]...))
		}
		c.mu.Unlock()
		if !lost {
			return n, a, nil
		}
	}
}

func (c *numbered) WriteTo(b []byte, a net.Addr) (int, error) {
	c.mu.Lock()
	c.out = append(c.out, append([]byte(nil), b...))
	c.mu.Unlock()
	return c.PacketConn.WriteTo(b, a)
}

func recordNumber(b []byte) int { return int(b[9])<<8 | int(b[10]) }

// The answer to a hello is numbered as the record the hello came in — the
// cookie's and the first ServerHello's alike (RFC 6347, 4.2.1): with the first
// cookie lost the client's hellos are records 0, 1 and 2, and it is answered
// in records 1 and 2, not 0 and 1.
func TestAnAnswerTakesItsHellosRecordNumber(t *testing.T) {
	srv := listenLocal(t)
	c := &numbered{PacketConn: socket(t), lose: 1}
	client, server := dial(t, srv, c, "the first cookie lost")
	talk(t, client, server)
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.out) < 3 || len(c.in) < 2 || !isCookieDatagram(c.in[0]) || c.in[1][13] != 2 {
		t.Fatalf("the client sent %d datagrams and was sent %d: not a cookie and a ServerHello first", len(c.out), len(c.in))
	}
	again, withCookie := c.out[1], c.out[2]
	if got, want := recordNumber(c.in[0]), recordNumber(again); got != want || want != 1 {
		t.Errorf("the cookie answers the hello of record %d in record %d", want, got)
	}
	if got, want := recordNumber(c.in[1]), recordNumber(withCookie); got != want || want != 2 {
		t.Errorf("the ServerHello answers the hello of record %d in record %d", want, got)
	}
}
