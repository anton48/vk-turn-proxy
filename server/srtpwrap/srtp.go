// Package srtpwrap provides a thin SRTP-over-DTLS adapter used by the
// server's -srtp listener mode (added in branch add-server-srtp-layer
// 2026-05-20) to accept traffic from clients running the SRTP-wrap
// transport. The wire framing makes our tunnel payload look like
// legitimate WebRTC media to VK's TURN-relay content classifier,
// completely bypassing VK's per-allocation shape policy. It exposes
// two entry points:
//
//   - Client(ctx, underlay, remote) -> net.Conn that performs the DTLS
//     handshake on top of an existing PacketConn (e.g. a TURN-relayed
//     conn returned by pion/turn) and returns a wrapper that frames
//     every Write call as one RTP/SRTP packet (PayloadType 100 — used
//     to imitate VP8 WebRTC video) and decrypts incoming SRTP packets
//     on Read.
//
//   - Listen(ctx, addr) -> *Server, then srv.Accept() to yield one
//     net.Conn per new source address. Server demultiplexes incoming
//     UDP packets by first-byte range (DTLS 20..63, RTP 128..191) so
//     that one listening socket can handle many simultaneous clients.
//
// Independent implementation written from the relevant RFCs (RFC 3550
// for RTP framing, RFC 3711 for SRTP, RFC 5764 for DTLS-SRTP key
// derivation) and the public APIs of pion/dtls + pion/rtp + pion/srtp.
// No code copied from any GPL-licensed third party.
package srtpwrap

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/pion/dtls/v3"
	"github.com/pion/dtls/v3/pkg/crypto/selfsign"
	"github.com/pion/rtp"
	"github.com/pion/srtp/v3"
)

const (
	// PayloadType for the synthetic RTP wrapper. 100 is the dynamic-range
	// value commonly assigned to VP8 in WebRTC SDP offers, so receivers
	// that classify by payload type see "looks like VP8 video".
	PayloadType uint8 = 100

	// MTU caps DTLS record + RTP+SRTP payload at a size that still fits
	// inside a single IP/UDP datagram after TURN ChannelData wrapping
	// (4 bytes) and IPv4/UDP headers (~28 bytes).
	MTU = 1200

	// HandshakeTimeout bounds a single DTLS handshake attempt.
	HandshakeTimeout = 10 * time.Second
)

// pktPool recycles []byte slices used to hand off freshly-read packets
// from the demux goroutine to wrappedConn.Read (via rtpCh / dtlsCh).
// Before this pool, every packet allocated a fresh []byte: at ~2400
// packets/sec under a 25 Mbps SRTP-tunnel speedtest, that's ~5 MB/sec
// of garbage generated just from this hand-off plus another 5 MB/sec
// from the symmetric hand-off in Server.demux (line below). The
// resulting heap-alloc spikes on the iOS side (28 MB observed
// 2026-05-24 build 132 at 18:02:16) pushed phys_footprint past the iOS
// NE per-process limit and triggered JETSAM_REASON_MEMORY_PERPROCESSLIMIT
// (RC=7 NS=1) — see iOS-side pkg/proxy/srtpwrap/srtp.go for the deep
// dive. Server-side doesn't have a jetsam ceiling, but the same per-
// packet alloc pattern is wasteful GC pressure regardless. This mirror
// of the iOS fix lands defensively for server-side GC efficiency.
//
// 2048-byte capacity covers max expected wire-format packet (~1280 WG
// MTU + ~22 bytes RTP/SRTP framing + ChannelData overhead + slack).
// Slices are returned with full cap restored so Get always sees a
// 2048-byte backing array regardless of last Get caller's reslice.
//
// Mirror of iOS build 133 (2026-05-24).
var pktPool = sync.Pool{
	New: func() interface{} {
		return make([]byte, 2048)
	},
}

// pktPoolGet returns a slice of length n backed by a pool buffer of
// cap 2048 (or larger via runtime growth from prior Put callers that
// returned an enlarged buffer). Caller is responsible for pktPoolPut
// once the slice is no longer needed.
func pktPoolGet(n int) []byte {
	b := pktPool.Get().([]byte)
	if cap(b) < n {
		// Rare: a previous caller stored a smaller buffer somehow.
		// Allocate one big enough.
		b = make([]byte, n)
	}
	return b[:n]
}

// pktPoolPut returns a slice to the pool. The slice is restored to its
// full backing-array length before storage so subsequent Get calls
// always see a fixed-capacity buffer.
func pktPoolPut(b []byte) {
	if b == nil {
		return
	}
	pktPool.Put(b[:cap(b)])
}

// IsDTLS reports whether b looks like the first byte of a DTLS record
// (ContentType range 20..63 per RFC 9147 + RFC 5764 demux table).
func IsDTLS(b byte) bool { return b >= 20 && b <= 63 }

// IsRTP reports whether b looks like the first byte of an RTP/SRTP
// packet (version-2 in top 2 bits → 128..191).
func IsRTP(b byte) bool { return b >= 128 && b <= 191 }

// ─── Client ───────────────────────────────────────────────────────────────

// Client performs a DTLS-SRTP handshake on top of an existing
// PacketConn talking to remote, and returns a net.Conn whose Read/Write
// methods carry user payload framed as RTP and encrypted as SRTP.
//
// underlay can be any net.PacketConn — including a TURN-relayed conn
// returned by pion/turn's client.Allocate().
func Client(ctx context.Context, underlay net.PacketConn, remote net.Addr) (net.Conn, error) {
	if underlay == nil {
		return nil, errors.New("srtpwrap: underlay is nil")
	}
	if remote == nil {
		return nil, errors.New("srtpwrap: remote is nil")
	}

	cert, err := selfsign.GenerateSelfSigned()
	if err != nil {
		return nil, fmt.Errorf("srtpwrap: cert gen: %w", err)
	}

	dtlsCh := make(chan []byte, 64)
	rtpCh := make(chan []byte, 4096)
	// See pkg/proxy/srtpwrap/srtp.go for the long explanation. tl;dr:
	// production callers cancel `ctx` immediately after Client() returns
	// (since they pass a handshake-timeout ctx), which would silently
	// kill the demux goroutine and drop every post-handshake RTP packet.
	// Demux lifetime is bound to wrappedConn.Close (via stopDemux below).
	demuxCtx, demuxCancel := context.WithCancel(context.Background())
	go runDemuxFromPacketConn(demuxCtx, underlay, dtlsCh, rtpCh)

	adapter := &packetConnAdapter{
		raw:    underlay,
		ch:     dtlsCh,
		addr:   remote,
		closed: make(chan struct{}),
	}

	// pion/dtls v3.x Client()/Server() only set up the Conn — the
	// handshake itself runs lazily on first Read/Write OR via an
	// explicit HandshakeContext call. Call it explicitly so we
	// control timeout + so ConnectionState is populated when we
	// extract SRTP keys below.
	dconn, err := dtls.Client(adapter, remote, &dtls.Config{
		Certificates:         []tls.Certificate{cert},
		ExtendedMasterSecret: dtls.RequireExtendedMasterSecret,
		SRTPProtectionProfiles: []dtls.SRTPProtectionProfile{
			dtls.SRTP_AES128_CM_HMAC_SHA1_80,
		},
		InsecureSkipVerify: true,
	})
	if err != nil {
		_ = adapter.Close()
		demuxCancel()
		return nil, fmt.Errorf("srtpwrap: dtls client init: %w", err)
	}
	hsCtx, hsCancel := context.WithTimeout(ctx, HandshakeTimeout)
	hsErr := dconn.HandshakeContext(hsCtx)
	hsCancel()
	if hsErr != nil {
		_ = dconn.Close()
		_ = adapter.Close()
		demuxCancel()
		return nil, fmt.Errorf("srtpwrap: dtls client handshake: %w", hsErr)
	}

	wrap, err := newWrappedConn(underlay, remote, dconn, rtpCh, true /*isClient*/, demuxCancel)
	if err != nil {
		_ = dconn.Close()
		_ = adapter.Close()
		demuxCancel()
		return nil, fmt.Errorf("srtpwrap: post-handshake setup: %w", err)
	}
	go wrap.watchPeer()
	return wrap, nil
}

// ─── Server ───────────────────────────────────────────────────────────────

// Server listens on a UDP socket and yields one wrapped conn per new
// source address.
type Server struct {
	raw    *net.UDPConn
	out    chan net.Conn
	errCh  chan error
	closed chan struct{}

	cert tls.Certificate

	mu       sync.Mutex
	sessions map[string]*serverSession // by address: the pending and the established — whoever answered a cookie from it
	knocks   map[string]*serverSession // by address and hello: the knocking
	knocking []*serverSession          // a handshake begun, the cookie not answered yet: the oldest first, at most maxKnocking
	pending  []*serverSession          // the cookie answered, still shaking hands: the oldest first, at most maxPending
	evicted  int                       // how many gave way, told once a minute
	toldAt   time.Time
	late     int           // handshakes that finished with no cookie answer seen going out
	patience time.Duration // a handshake's whole time: HandshakeTimeout, shorter in a test

	unfinished teller // failed handshakes: a few a minute told one by one, the rest counted
}

type serverSession struct {
	key    string
	knock  string // its name among the knocks: the address and its hello's random (s.mu)
	cookie []byte // the datagram that took the cookie to the client, kept to be sent again (s.mu)
	dtlsCh chan []byte
	rtpCh  chan []byte     // nil until the cookie is answered: a knock has no queue (s.mu)
	ctx    context.Context // the handshake's: cancelled when a newer one needs its place
	cancel context.CancelFunc
	wrap   *wrappedConn // nil until the handshake is done
}

// A session costs tens of KB from its first packet, and any address may send
// one, so what nobody has proved yet is bounded: only the start of a DTLS
// handshake opens a session, and beyond maxPending unfinished handshakes the
// oldest gives way. A real handshake takes under a second; a stranger's stands
// until it is pushed out or times out.
const (
	maxKnocking  = 1024 // the cookie not answered yet: a session with no queue each
	maxPending   = 512  // the cookie answered, the handshake not finished
	dtlsQueueLen = 64
)

// Two bounds, because a ClientHello costs its sender one packet and may name
// any source address. The server answers it with a cookie (pion's
// HelloVerifyRequest) that only the owner of that address can send back. Until
// it comes back a session is KNOCKING: it has no packet queue, there are at most
// maxKnocking of them, and the oldest gives way to a newcomer. With the cookie
// answered it is PENDING — its address is its own — and no knock can take its
// place: forged hellos cost a real client its handshake only if maxKnocking of
// them arrive inside the one round trip the cookie takes, not inside the whole
// handshake. The pending give way among themselves.
//
// And an address is nobody's until a cookie has been answered from it. Till
// then each hello from it is a knock of its own, told from the others by its
// random: a hello that is not the client's — forged from the client's address,
// before the client's or beside it — opens a knock next to the client's and
// spoils nothing. One session an address would let it: pion holds to the first
// hello it was given, deaf to another or shaking hands on the stranger's
// parameters. The first knock to answer its cookie gets the address.

// isClientHello: a plaintext DTLS handshake record that begins a ClientHello.
func isClientHello(b []byte) bool {
	return len(b) > 13 && b[0] == 22 && b[1] == 0xfe && b[3] == 0 && b[4] == 0 && b[13] == 1
}

// isPlainAlert: an unencrypted alert. Behind a finished handshake it is
// nobody's word: whoever knows the address could end the session with it.
func isPlainAlert(b []byte) bool {
	return len(b) > 4 && b[0] == 21 && b[3] == 0 && b[4] == 0
}

// isCookie: a datagram of the server's own that begins with a plaintext
// HelloVerifyRequest — pion's answer to a first hello, the cookie in it.
func isCookie(b []byte) bool {
	return len(b) > 13 && b[0] == 22 && b[3] == 0 && b[4] == 0 && b[13] == 3
}

// isServerHello: a datagram of the server's own that begins with a plaintext
// ServerHello. pion sends one only to a client that has sent its cookie back.
// helloOf names the handshake a ClientHello belongs to — its random, the same
// in a handshake's first hello and in the one that brings the cookie back —
// and says whether it is the first. "" for anything else.
func helloOf(b []byte) (who string, first bool) {
	if !isClientHello(b) || len(b) < 59 {
		return "", false
	}
	return string(b[27:59]), b[17] == 0 && b[18] == 0
}

func isServerHello(b []byte) bool {
	return len(b) > 13 && b[0] == 22 && b[3] == 0 && b[4] == 0 && b[13] == 2
}

// open registers a knock from the address key under its name; s.mu is held.
func (s *Server) open(key, knock string) *serverSession {
	if len(s.knocking) >= maxKnocking {
		s.pushOut(s.knocking[0])
	}
	sess := &serverSession{key: key, knock: knock, dtlsCh: make(chan []byte, dtlsQueueLen)}
	sess.ctx, sess.cancel = context.WithTimeout(context.Background(), s.patience)
	s.knocks[knock] = sess
	s.knocking = append(s.knocking, sess)
	return sess
}

// pushOut ends old's handshake: a newer one needs its place. s.mu is held.
func (s *Server) pushOut(old *serverSession) {
	s.forget(old)
	old.cancel()
	if s.evicted++; time.Since(s.toldAt) > time.Minute {
		log.Printf("srtp: unfinished handshakes at a bound (%d that have not answered the cookie, %d that have): the oldest gives way, %d so far",
			maxKnocking, maxPending, s.evicted)
		s.toldAt = time.Now()
	}
}

// keep remembers the datagram that takes sess's cookie to its client. pion
// says the cookie once: a client that did not get it sends its first hello
// again and again, pion has had that hello, and the handshake is lost with
// one datagram. The demux sends the kept one again instead — the same cookie,
// so an answer to either copy is good.
func (s *Server) keep(sess *serverSession, b []byte) {
	b = append([]byte(nil), b...) // the buffer is the library's
	s.mu.Lock()
	sess.cookie = b
	s.mu.Unlock()
}

// prove: sess's client has sent the cookie back — seen as pion's answer to
// that, the ServerHello, going out — so the address is its own. It leaves the
// knocking for the pending, takes the address — unless another handshake from
// it answered first — and gets the queue its packets will want. late says
// the handshake finished with that answer never seen: the library's flights
// are not what isServerHello knows, and until that is mended every client
// stands among the knocks to the end of its handshake.
func (s *Server) prove(sess *serverSession, late bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	i := slices.Index(s.knocking, sess)
	if i < 0 {
		return // pending already, or pushed out
	}
	s.knocking = slices.Delete(s.knocking, i, i+1)
	delete(s.knocks, sess.knock)
	if _, owned := s.sessions[sess.key]; owned {
		sess.cancel() // the address is already another handshake's
		return
	}
	if late {
		if s.late++; s.late == 1 {
			log.Printf("srtp: a handshake finished and its cookie's answer was not seen going out: clients are not told from knocks before they finish")
		}
	}
	if len(s.pending) >= maxPending {
		s.pushOut(s.pending[0])
	}
	sess.rtpCh = make(chan []byte, rtpQueueCap)
	s.sessions[sess.key] = sess
	s.pending = append(s.pending, sess)
}

// settle takes sess off the unfinished; s.mu is held.
func (s *Server) settle(sess *serverSession) {
	if i := slices.Index(s.knocking, sess); i >= 0 {
		s.knocking = slices.Delete(s.knocking, i, i+1)
	}
	if i := slices.Index(s.pending, sess); i >= 0 {
		s.pending = slices.Delete(s.pending, i, i+1)
	}
}

// forget drops sess, and only it: the address may have a successor by now.
// s.mu is held.
func (s *Server) forget(sess *serverSession) {
	s.settle(sess)
	if s.knocks[sess.knock] == sess {
		delete(s.knocks, sess.knock)
	}
	if s.sessions[sess.key] == sess {
		delete(s.sessions, sess.key)
	}
}

// Listen opens the UDP socket and starts the demultiplexer goroutine.
func Listen(addr *net.UDPAddr) (*Server, error) {
	raw, err := net.ListenUDP("udp", addr)
	if err != nil {
		return nil, fmt.Errorf("srtpwrap: listen %s: %w", addr, err)
	}
	cert, err := selfsign.GenerateSelfSigned()
	if err != nil {
		_ = raw.Close()
		return nil, fmt.Errorf("srtpwrap: cert gen: %w", err)
	}
	s := &Server{
		raw:      raw,
		out:      make(chan net.Conn, 16),
		errCh:    make(chan error, 1),
		closed:   make(chan struct{}),
		cert:     cert,
		sessions: make(map[string]*serverSession),
		knocks:   make(map[string]*serverSession),
		patience: HandshakeTimeout,
	}
	s.unfinished = teller{every: time.Minute, budget: tellPerMinute, what: "handshakes that did not finish"}
	go s.demux()
	return s, nil
}

// Addr returns the local UDP address.
func (s *Server) Addr() net.Addr { return s.raw.LocalAddr() }

// Accept blocks until a new session has finished its DTLS handshake.
func (s *Server) Accept(ctx context.Context) (net.Conn, error) {
	select {
	case c, ok := <-s.out:
		if !ok {
			return nil, io.EOF
		}
		return c, nil
	case err := <-s.errCh:
		return nil, err
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-s.closed:
		return nil, net.ErrClosed
	}
}

// Close says goodbye on every session, so that the clients re-dial at once
// instead of finding out by silence, then closes the UDP socket.
func (s *Server) Close() error {
	select {
	case <-s.closed:
		return nil
	default:
		close(s.closed)
	}
	s.unfinished.stop()
	s.mu.Lock()
	var live []*wrappedConn
	for _, sess := range s.sessions {
		if sess.wrap != nil {
			live = append(live, sess.wrap)
		}
	}
	s.mu.Unlock()
	for _, w := range live {
		_ = w.Close()
	}
	return s.raw.Close()
}

func (s *Server) demux() {
	buf := make([]byte, 2048)
	for {
		n, src, err := s.raw.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-s.closed:
				return
			default:
				log.Printf("srtpwrap: demux read error: %v", err)
				continue
			}
		}
		if n == 0 {
			continue
		}
		key := src.String()
		var rtpCh chan []byte // the session's queue as s.mu showed it: a knock has none
		s.mu.Lock()
		sess, ok := s.sessions[key]
		if !ok {
			// Nobody has answered a cookie from this address: only a hello is
			// heard from it, and it goes to its own handshake's knock.
			who, first := helloOf(buf[:n])
			if sess, ok = s.knocks[key+who]; !ok && !first {
				s.mu.Unlock()
				continue // not a hello, or the later hello of a handshake that is not here
			}
			var again []byte
			if !ok {
				sess = s.open(key, key+who)
				go s.handshakeAndPublish(src, sess)
			} else if first {
				again = sess.cookie // its first hello once more: the cookie did not reach it
			}
			s.mu.Unlock()
			if again != nil {
				_, _ = s.raw.WriteTo(again, src)
			}
		} else {
			established := sess.wrap != nil
			rtpCh = sess.rtpCh
			s.mu.Unlock()
			if established && isPlainAlert(buf[:n]) {
				continue
			}
		}
		// pktPoolGet returns a pool-backed slice; pktPoolPut on consumer
		// side (wrappedConn.Read after decrypt for RTP; packetConnAdapter
		// doesn't currently Put, so the rare handshake-only DTLS leak
		// stays bounded by N*max-handshake-packets — same trade-off as
		// the iOS side).
		pkt := pktPoolGet(n)
		copy(pkt, buf[:n])
		switch {
		case IsDTLS(pkt[0]):
			select {
			case sess.dtlsCh <- pkt:
			default:
				noteDTLSDrop(src)
				pktPoolPut(pkt)
			}
		case IsRTP(pkt[0]):
			select {
			case rtpCh <- pkt:
				// Sampled here rather than on a timer: the depth that matters
				// is the one an arriving packet finds, and a timer would mostly
				// sample the quiet gaps between bursts.
				noteRTPEnqueued(len(rtpCh))
			default:
				noteRTPDrop(src)
				pktPoolPut(pkt)
			}
		default:
			// First byte matches neither DTLS nor RTP — return to pool
			// before dropping so the slice doesn't leak.
			pktPoolPut(pkt)
		}
	}
}

func (s *Server) handshakeAndPublish(src net.Addr, sess *serverSession) {
	t0 := time.Now()
	defer sess.cancel()
	drop := func() {
		s.mu.Lock()
		s.forget(sess)
		s.mu.Unlock()
	}
	adapter := &packetConnAdapter{
		raw:    s.raw,
		ch:     sess.dtlsCh,
		addr:   src,
		closed: make(chan struct{}),
	}
	adapter.cookie = func(b []byte) { s.keep(sess, b) }
	adapter.answered = func() { s.prove(sess, false) }
	dconn, err := dtls.Server(adapter, src, &dtls.Config{
		Certificates:         []tls.Certificate{s.cert},
		ExtendedMasterSecret: dtls.RequireExtendedMasterSecret,
		SRTPProtectionProfiles: []dtls.SRTPProtectionProfile{
			dtls.SRTP_AES128_CM_HMAC_SHA1_80,
		},
	})
	if err != nil {
		log.Printf("srtpwrap: dtls.Server() failed for %s: %v", src, err)
		_ = adapter.Close()
		drop()
		return
	}
	// Explicit handshake — pion/dtls Server() returns before
	// handshake runs (handshake is lazy on first Read/Write).
	hsErr := dconn.HandshakeContext(sess.ctx)
	if hsErr != nil {
		// Pushed out: counted, not told. Any other end: a few a minute are told
		// one by one — the address is what a client's log is joined by — and
		// the rest counted, for a stranger can make as many as it likes.
		if !errors.Is(sess.ctx.Err(), context.Canceled) && s.unfinished.allow() {
			log.Printf("srtpwrap: handshake failed for %s after %s: %v", src, time.Since(t0).Round(time.Millisecond), hsErr)
		}
		_ = dconn.Close()
		_ = adapter.Close()
		drop()
		return
	}
	// The queue came with the cookie's answer; prove does nothing here unless
	// that answer went unseen.
	s.prove(sess, true)
	s.mu.Lock()
	rtpCh := sess.rtpCh
	s.mu.Unlock()
	if rtpCh == nil { // pushed out before it had one: nothing would reach it
		_ = dconn.Close()
		_ = adapter.Close()
		return
	}
	wrap, err := newWrappedConn(s.raw, src, dconn, rtpCh, false /*isClient*/, nil)
	if err != nil {
		log.Printf("srtpwrap: newWrappedConn failed for %s: %v", src, err)
		_ = dconn.Close()
		_ = adapter.Close()
		drop()
		return
	}
	wrap.onClose = drop
	s.mu.Lock()
	registered := s.sessions[sess.key] == sess
	s.settle(sess)
	sess.wrap = wrap
	s.mu.Unlock()
	if !registered { // pushed out in the last instant: nothing would reach it
		_ = wrap.Close()
		return
	}
	go wrap.watchPeer()
	log.Printf("srtpwrap: session %s ready (handshake %s)", src, time.Since(t0).Round(time.Millisecond))
	select {
	case s.out <- wrap:
	case <-s.closed:
		_ = wrap.Close()
	}
}

// ─── packetConnAdapter ────────────────────────────────────────────────────

// packetConnAdapter exposes a channel of demuxed DTLS bytes as a
// net.PacketConn so pion/dtls can read handshake records from it
// while RTP/SRTP traffic on the same UDP socket is routed elsewhere.
// Writes pass through unchanged to the underlying raw conn.
type packetConnAdapter struct {
	raw       net.PacketConn
	ch        chan []byte
	addr      net.Addr
	closed    chan struct{}
	closeOnce sync.Once

	cookie       func([]byte) // called with every datagram that takes a cookie out
	answered     func()       // called once, when a ServerHello goes out; nil on a client's side
	answeredOnce sync.Once

	mu    sync.Mutex
	dlExp time.Time
	dlCh  chan struct{}
}

func (a *packetConnAdapter) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		dl := a.deadlineCh()
		select {
		case pkt, ok := <-a.ch:
			if !ok {
				return 0, nil, net.ErrClosed
			}
			return copy(b, pkt), a.addr, nil
		case <-a.closed:
			return 0, nil, net.ErrClosed
		case <-dl:
			if a.deadlineExpired() {
				return 0, nil, os.ErrDeadlineExceeded
			}
		}
	}
}

func (a *packetConnAdapter) WriteTo(b []byte, _ net.Addr) (int, error) {
	if a.cookie != nil && isCookie(b) {
		a.cookie(b)
	}
	if a.answered != nil && isServerHello(b) {
		a.answeredOnce.Do(a.answered)
	}
	return a.raw.WriteTo(b, a.addr)
}

func (a *packetConnAdapter) LocalAddr() net.Addr { return a.raw.LocalAddr() }

func (a *packetConnAdapter) SetDeadline(t time.Time) error {
	a.setDl(t)
	return nil
}

func (a *packetConnAdapter) SetReadDeadline(t time.Time) error {
	a.setDl(t)
	return nil
}

func (a *packetConnAdapter) SetWriteDeadline(t time.Time) error { return nil }

func (a *packetConnAdapter) Close() error {
	a.closeOnce.Do(func() { close(a.closed) })
	return nil
}

func (a *packetConnAdapter) deadlineCh() <-chan struct{} {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.dlCh == nil {
		a.dlCh = make(chan struct{})
	}
	return a.dlCh
}

func (a *packetConnAdapter) deadlineExpired() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return !a.dlExp.IsZero() && !time.Now().Before(a.dlExp)
}

func (a *packetConnAdapter) setDl(t time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.dlCh != nil {
		select {
		case <-a.dlCh:
		default:
			close(a.dlCh)
		}
	}
	a.dlCh = make(chan struct{})
	a.dlExp = t
	if !t.IsZero() {
		dur := time.Until(t)
		if dur <= 0 {
			close(a.dlCh)
			return
		}
		ch := a.dlCh
		// CAS-style timer callback: only close ch if it's still the
		// current deadline channel AND not already closed. Without this
		// guard, setDl(t1) → setDl(t2) closes ch1 inline, then ch1's
		// orphan timer fires and panics with "close of closed channel".
		// Observed 2026-05-20 on the server side simultaneously with
		// the iOS-side wrappedConn variant — same bug pattern.
		time.AfterFunc(dur, func() {
			a.mu.Lock()
			defer a.mu.Unlock()
			if a.dlCh != ch {
				return
			}
			select {
			case <-ch:
			default:
				close(ch)
			}
		})
	}
}

// ─── wrappedConn — the SRTP-encrypted net.Conn ────────────────────────────

type wrappedConn struct {
	underlay net.PacketConn
	remote   net.Addr
	dtlsConn *dtls.Conn
	encCtx   *srtp.Context
	decCtx   *srtp.Context

	rxCh chan []byte
	ssrc uint32

	mu  sync.Mutex
	seq uint16
	ts  uint32

	closeOnce sync.Once
	closed    chan struct{}
	onClose   func()

	dlMu     sync.Mutex
	dlExp    time.Time
	dlCh     chan struct{}
	dlClosed bool        // dlCh currently closed? recreate before next arm (mirror iOS build 146)
	dlTimer  *time.Timer // single reusable deadline timer; Reset, not AfterFunc-per-call (mirror iOS build 146)

	// stopDemux is set on the client side so Close() unwinds the
	// background packet demux goroutine.
	stopDemux func()

	// Per-side reusable scratch buffers. See iOS-side pkg/proxy/
	// srtpwrap for the long explanation. Cuts ~4 allocs per packet
	// (DecryptRTP output, MarshalTo target, EncryptRTP output, plus
	// pion's internal small allocations). Safe without mutex because
	// the pumpBidirectional goroutines in main.go dedicate one
	// goroutine to Read and one to Write per net.Conn.
	rxDecBuf     []byte
	txMarshalBuf []byte
	txEncBuf     []byte
}

func newWrappedConn(underlay net.PacketConn, remote net.Addr, dconn *dtls.Conn,
	rxCh chan []byte, isClient bool, stopDemux func(),
) (*wrappedConn, error) {
	state, ok := dconn.ConnectionState()
	if !ok {
		return nil, errors.New("srtpwrap: dtls connection state unavailable")
	}

	cfg := &srtp.Config{Profile: srtp.ProtectionProfileAes128CmHmacSha1_80}
	if err := cfg.ExtractSessionKeysFromDTLS(&state, isClient); err != nil {
		return nil, fmt.Errorf("srtpwrap: extract session keys: %w", err)
	}

	encCtx, err := srtp.CreateContext(cfg.Keys.LocalMasterKey, cfg.Keys.LocalMasterSalt, cfg.Profile)
	if err != nil {
		return nil, fmt.Errorf("srtpwrap: enc context: %w", err)
	}
	decCtx, err := srtp.CreateContext(cfg.Keys.RemoteMasterKey, cfg.Keys.RemoteMasterSalt, cfg.Profile)
	if err != nil {
		return nil, fmt.Errorf("srtpwrap: dec context: %w", err)
	}

	var ssrcB [4]byte
	if _, err := rand.Read(ssrcB[:]); err != nil {
		return nil, fmt.Errorf("srtpwrap: ssrc random: %w", err)
	}

	return &wrappedConn{
		underlay:  underlay,
		remote:    remote,
		dtlsConn:  dconn,
		encCtx:    encCtx,
		decCtx:    decCtx,
		rxCh:      rxCh,
		ssrc:      binary.BigEndian.Uint32(ssrcB[:]),
		closed:    make(chan struct{}),
		stopDemux: stopDemux,
	}, nil
}

func (c *wrappedConn) Read(b []byte) (int, error) {
	for {
		dl := c.deadlineCh()
		select {
		case pkt, ok := <-c.rxCh:
			if !ok {
				return 0, net.ErrClosed
			}
			// Reuse c.rxDecBuf — see iOS-side srtpwrap for rationale.
			if cap(c.rxDecBuf) < len(pkt) {
				c.rxDecBuf = make([]byte, 0, len(pkt)+64)
			}
			// Captured BEFORE the pool put below: after it, pkt may already
			// have been handed to another goroutine and its length is not ours
			// to read.
			pktLen := len(pkt)
			plain, err := c.decCtx.DecryptRTP(c.rxDecBuf[:0], pkt, nil)
			// pkt's encrypted payload was decrypted into c.rxDecBuf — pkt
			// itself is no longer needed regardless of err. Return to pool
			// before any return/continue (mirror of iOS build 133).
			pktPoolPut(pkt)
			if err != nil {
				// 🚨 COUNTED, because this drop is invisible everywhere else:
				// it happens BEFORE the loss counter observes, so it surfaces
				// downstream as a gap in the sender's counter space and reads
				// as network loss. See qstats.go.
				noteUnwrapDecryptFail(c.remote, pktLen, err)
				continue
			}
			c.rxDecBuf = plain[:0]
			var hdr rtp.Header
			n, err := hdr.Unmarshal(plain)
			if err != nil {
				noteUnwrapHeaderFail(c.remote, pktLen, err)
				continue
			}
			noteUnwrapDelivered()
			return copy(b, plain[n:]), nil
		case <-c.closed:
			return 0, net.ErrClosed
		case <-dl:
			if c.deadlineExpired() {
				return 0, os.ErrDeadlineExceeded
			}
		}
	}
}

func (c *wrappedConn) Write(b []byte) (int, error) {
	// Lock held for the entire method, not just the seq/ts increment.
	// Mirror of the client-side fix in cacggghp/vk-turn-proxy-ios
	// pkg/proxy/srtpwrap/srtp.go: pion's srtp.Context.EncryptRTP is
	// NOT safe for concurrent use (HMAC-SHA1 keeps internal state across
	// Sum() calls), and the per-conn scratch buffers (txMarshalBuf,
	// txEncBuf) cannot be safely shared between Write callers either.
	// Server-side pumpBidirectional currently has only one writer per
	// wrappedConn, so this race is not actively triggered today — but
	// holding the lock through the entire Write is defensive against
	// any future caller that adds a second writer (e.g. server-side
	// probe-back, multi-stream multiplexing). The client side hit this
	// race in build 125 production after the probe sender goroutine
	// was added — see the iOS commit for the full panic stack.
	c.mu.Lock()
	defer c.mu.Unlock()

	seq := c.seq
	ts := c.ts
	c.seq++
	c.ts += uint32(len(b))

	pkt := rtp.Packet{
		Header: rtp.Header{
			Version:        2,
			PayloadType:    PayloadType,
			SequenceNumber: seq,
			Timestamp:      ts,
			SSRC:           c.ssrc,
		},
		Payload: b,
	}
	// Reuse c.txMarshalBuf and c.txEncBuf — see iOS-side srtpwrap.
	needSize := pkt.MarshalSize()
	if cap(c.txMarshalBuf) < needSize {
		c.txMarshalBuf = make([]byte, needSize+64)
	}
	rawLen, err := pkt.MarshalTo(c.txMarshalBuf[:needSize])
	if err != nil {
		return 0, fmt.Errorf("rtp marshal: %w", err)
	}
	raw := c.txMarshalBuf[:rawLen]
	encSize := rawLen + 16
	if cap(c.txEncBuf) < encSize {
		c.txEncBuf = make([]byte, 0, encSize+64)
	}
	enc, err := c.encCtx.EncryptRTP(c.txEncBuf[:0], raw, nil)
	if err != nil {
		return 0, fmt.Errorf("srtp encrypt: %w", err)
	}
	c.txEncBuf = enc[:0]
	if _, err := c.underlay.WriteTo(enc, c.remote); err != nil {
		return 0, err
	}
	return len(b), nil
}

// watchPeer ends the connection when the peer says it is over (DTLS
// close_notify). Nothing else reads the DTLS leg after the handshake, so the
// goodbye went unheard and the other side found out by minutes of silence.
func (c *wrappedConn) watchPeer() {
	buf := make([]byte, 64)
	for {
		// Behind the handshake the leg carries no data: an answer other than
		// the end is a stray record.
		if _, err := c.dtlsConn.Read(buf); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, dtls.ErrConnClosed) || errors.Is(err, net.ErrClosed) {
				_ = c.Close()
				return
			}
			select {
			case <-c.closed:
				return
			case <-time.After(100 * time.Millisecond):
			}
		}
	}
}

func (c *wrappedConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		close(c.closed)
		if c.onClose != nil {
			c.onClose()
		}
		if c.dtlsConn != nil {
			err = c.dtlsConn.Close()
		}
		if c.stopDemux != nil {
			c.stopDemux()
		}
	})
	return err
}

func (c *wrappedConn) LocalAddr() net.Addr  { return c.underlay.LocalAddr() }
func (c *wrappedConn) RemoteAddr() net.Addr { return c.remote }

func (c *wrappedConn) SetDeadline(t time.Time) error {
	c.setDl(t)
	return nil
}
func (c *wrappedConn) SetReadDeadline(t time.Time) error {
	c.setDl(t)
	return nil
}
func (c *wrappedConn) SetWriteDeadline(_ time.Time) error { return nil }

func (c *wrappedConn) deadlineCh() <-chan struct{} {
	c.dlMu.Lock()
	defer c.dlMu.Unlock()
	if c.dlCh == nil {
		c.dlCh = make(chan struct{})
		c.dlClosed = false
	}
	return c.dlCh
}

func (c *wrappedConn) deadlineExpired() bool {
	c.dlMu.Lock()
	defer c.dlMu.Unlock()
	return !c.dlExp.IsZero() && !time.Now().Before(c.dlExp)
}

// setDl arms the read deadline. Mirror of iOS pkg/proxy/srtpwrap build 146: a
// single reusable per-conn timer (Reset) replaces make(chan struct{}) +
// time.AfterFunc(30s)-per-call, which allocated a channel + a 30s-pending timer
// on EVERY call (a per-packet allocation + retention source when the read loop
// re-arms the deadline before each Read). Reusing one timer is allocation-free
// in steady state and makes the old "superseded timer double-closes dlCh" race
// structurally impossible (dlExp/dlClosed guards kept regardless).
func (c *wrappedConn) setDl(t time.Time) {
	c.dlMu.Lock()
	defer c.dlMu.Unlock()
	c.dlExp = t
	if c.dlCh == nil || c.dlClosed {
		c.dlCh = make(chan struct{})
		c.dlClosed = false
	}
	if t.IsZero() {
		if c.dlTimer != nil {
			c.dlTimer.Stop()
		}
		return
	}
	dur := time.Until(t)
	if dur <= 0 {
		close(c.dlCh)
		c.dlClosed = true
		if c.dlTimer != nil {
			c.dlTimer.Stop()
		}
		return
	}
	if c.dlTimer == nil {
		c.dlTimer = time.AfterFunc(dur, c.fireDeadline)
	} else {
		c.dlTimer.Reset(dur)
	}
}

// fireDeadline runs on the runtime timer goroutine when the reusable deadline
// timer expires; closes dlCh to wake a blocked Read unless a concurrent setDl
// pushed the deadline into the future (the single timer was Reset and will fire
// again later). dlMu serialises against setDl; the dlExp/dlClosed guards make a
// stale fire a no-op and prevent close-of-closed.
func (c *wrappedConn) fireDeadline() {
	c.dlMu.Lock()
	defer c.dlMu.Unlock()
	if c.dlExp.IsZero() || time.Now().Before(c.dlExp) {
		return
	}
	if c.dlCh != nil && !c.dlClosed {
		close(c.dlCh)
		c.dlClosed = true
	}
}

// ─── client-side demux from a single-peer PacketConn ──────────────────────

func runDemuxFromPacketConn(ctx context.Context, raw net.PacketConn, dtlsCh, rtpCh chan<- []byte) {
	// See iOS pkg/proxy/srtpwrap/srtp.go for the long story. tl;dr: the
	// previous 500ms-polling pattern was a CPU-wakeup-budget killer on
	// iOS Network Extension. Block on ReadFrom and use AfterFunc to set
	// the deadline only on ctx cancellation.
	stop := context.AfterFunc(ctx, func() {
		_ = raw.SetReadDeadline(time.Now())
	})
	defer stop()

	buf := make([]byte, 2048)
	for {
		n, _, err := raw.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			if errors.Is(err, net.ErrClosed) {
				return
			}
			var ne net.Error
			if errors.Is(err, os.ErrDeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()) {
				_ = raw.SetReadDeadline(time.Time{})
				continue
			}
			continue
		}
		if n == 0 {
			continue
		}
		// pktPoolGet returns a pool-backed slice; pktPoolPut on
		// wrappedConn.Read consumer side returns it after decrypt.
		// Mirror of iOS build 133. Server-side primary motivation is GC
		// efficiency under sustained load (no jetsam pressure here).
		pkt := pktPoolGet(n)
		copy(pkt, buf[:n])
		switch {
		case IsDTLS(pkt[0]):
			select {
			case dtlsCh <- pkt:
			case <-ctx.Done():
				pktPoolPut(pkt)
				return
			}
		case IsRTP(pkt[0]):
			select {
			case rtpCh <- pkt:
			case <-ctx.Done():
				pktPoolPut(pkt)
				return
			}
		default:
			// First byte matches neither DTLS nor RTP — return to pool.
			pktPoolPut(pkt)
		}
	}
}

