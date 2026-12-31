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
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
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
	"sync/atomic"
	"time"

	"github.com/pion/dtls/v3"
	"github.com/pion/dtls/v3/pkg/crypto/selfsign"
	"github.com/pion/dtls/v3/pkg/protocol/recordlayer"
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
	var established atomic.Bool // the handshake is done: the demux hears no plain record but a handshake message from here
	go runDemuxFromPacketConn(demuxCtx, underlay, dtlsCh, rtpCh, &established)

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

	established.Store(true)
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
	sessions map[string]*serverSession // by address: whoever brought its cookie back — the pending and the established
	pending  []*serverSession          // still shaking hands, the oldest first; at most maxPending
	evicted  int                       // how many gave way, told once a minute
	toldAt   time.Time
	patience time.Duration // a handshake's whole time: HandshakeTimeout, shorter in a test
	keys     [2][]byte     // the cookies' key, and the one before it
	keyAt    time.Time     // when the newer key was made

	unfinished teller // failed handshakes: a few a minute told one by one, the rest counted
}

type serverSession struct {
	key    string
	seq    int    // the message sequence number of the hello that brought the cookie back: pion begins there
	rec    uint64 // …and the number of the record it came in: the server's first answer takes it
	dtlsCh chan []byte
	rtpCh  chan []byte
	ctx    context.Context // the handshake's: cancelled when a newer one needs its place
	cancel context.CancelFunc
	wrap   *wrappedConn // nil until the handshake is done
}

// Any address may send a packet, and a ClientHello costs its sender one packet
// and may name any source address. So nothing is kept for a hello: the listener
// answers it itself with a cookie (a HelloVerifyRequest; RFC 6347, 4.2.1) made
// from the address under a key — a MAC, no state — and opens a session only for
// a hello that brings the cookie back, which the owner of the address alone can
// do. pion begins from that hello (HelloVerifiedSequence, the first divergence of
// third_party/pion-dtls): its own cookie lives in a session, and a session a
// hello is what a forged flood fills.
//
// What is opened is bounded still. A client that answers its cookie and never
// finishes holds a session to its handshake's end: at most maxPending of them,
// and the oldest gives way.
const (
	maxPending   = 512
	dtlsQueueLen = 64

	// Media that comes before the handshake is done has no reader yet. A real
	// client's first packets can overtake the publishing of its session by a
	// moment, no more; a whole queue for each unfinished handshake was a
	// gigabyte for anybody with a cookie (maxPending x rtpQueueCap x 2048).
	earlyRTP = 32

	// The cookies' key turns over on this beat and the one before it is still
	// taken: a cookie is good for one to two of these, and a handshake's
	// cookie comes back inside a second or two.
	cookieKeyLife = time.Minute
)

// isClientHello: a plaintext DTLS handshake record that begins a ClientHello.
func isClientHello(b []byte) bool {
	return len(b) > 13 && b[0] == 22 && b[1] == 0xfe && b[3] == 0 && b[4] == 0 && b[13] == 1
}

// afterHandshake returns what of a datagram is heard on the DTLS leg once the
// handshake is done; b is compacted in place. An unencrypted record is
// nobody's word then — whoever knows the address could send it — and pion acts
// on more of them than alerts: a plain alert ends the connection, and plain
// application data, a change-cipher-spec with a wrong body or a record of an
// unknown type make it send the PEER a fatal alert of its own. So of epoch 0
// only handshake messages stay (a flight sent again is answered by them), and
// every record is looked at, not the datagram's first: pion takes a datagram
// apart and hears each record by itself — the split here is pion's own
// function. Encrypted records, the peer's goodbye among them, pass as they are.
func afterHandshake(b []byte) []byte {
	recs, err := recordlayer.UnpackDatagram(b)
	if err != nil {
		return nil // pion drops such a datagram whole
	}
	n, cut := 0, false
	for _, r := range recs {
		if r[3]|r[4] == 0 && r[0] != 22 {
			cut = true
			continue
		}
		if cut {
			copy(b[n:], r)
		}
		n += len(r)
	}
	return b[:n]
}

// helloOf takes a ClientHello apart as far as the cookie exchange needs: its
// message sequence number — a client's first hello is 0, the one that brings a
// cookie back 1 — and the cookie it carries. ok is false for anything else, a
// hello in fragments or beside another record included: no client of ours
// sends one.
func helloOf(b []byte) (seq int, rec uint64, cookie []byte, ok bool) {
	if !isClientHello(b) || len(b) < 60 || int(b[11])<<8|int(b[12]) != len(b)-13 ||
		b[19]|b[20]|b[21] != 0 || b[14] != b[22] || b[15] != b[23] || b[16] != b[24] {
		return 0, 0, nil, false
	}
	at := 60 + int(b[59]) // the cookie's length byte, behind the session id
	if at >= len(b) || at+1+int(b[at]) > len(b) {
		return 0, 0, nil, false
	}
	rec = uint64(b[5])<<40 | uint64(b[6])<<32 | uint64(b[7])<<24 | uint64(b[8])<<16 | uint64(b[9])<<8 | uint64(b[10])
	return int(b[17])<<8 | int(b[18]), rec, b[at+1 : at+1+int(b[at])], true
}

// cookieOf: the cookie of the address key under one key. Of the address alone:
// it says «whoever sends this receives at that address» and nothing of which
// hello it answered, so a client that was handed the answer to a stranger's
// hello holds a good cookie all the same.
func cookieOf(secret []byte, key string) []byte {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte(key))
	return m.Sum(nil)[:20]
}

// cookieDatagram: a HelloVerifyRequest for the hello in record number rec —
// message number 0, and the record numbered as the hello it answers (RFC 6347,
// 4.2.1: no state counts the answers, so the hello's number is what keeps two
// of them apart). A client's first hello is record 0: what it has always been
// sent.
func cookieDatagram(cookie []byte, rec uint64) []byte {
	b := []byte{22, 0xfe, 0xfd, 0, 0, byte(rec >> 40), byte(rec >> 32), byte(rec >> 24), byte(rec >> 16), byte(rec >> 8), byte(rec), 0, 35, // a handshake record of 35 bytes, epoch 0
		3, 0, 0, 23, 0, 0, 0, 0, 0, 0, 0, 23, // a whole HelloVerifyRequest of 23 bytes, message number 0
		0xfe, 0xfd, 20} // DTLS 1.2, and a cookie of twenty bytes
	return append(b, cookie...)
}

// cookies returns key's cookie under the newer key and under the one before,
// turning the keys over when that is due; s.mu is held.
func (s *Server) cookies(key string, now time.Time) (cur, prev []byte) {
	if age := now.Sub(s.keyAt); age >= cookieKeyLife {
		s.turnKeys(now, age >= 2*cookieKeyLife)
	}
	return cookieOf(s.keys[0], key), cookieOf(s.keys[1], key)
}

// turnKeys makes a new key and keeps the last one as the one before — unless
// that one is stale itself (nothing came for two lives): then both are new,
// so that no cookie outlives two lives however quiet the listener was. A key
// is turned when a hello comes, which may be late in its life: its turn is
// stamped with the beat it was due on, not with that hello's moment, or the
// one before it would be taken for up to a third life.
func (s *Server) turnKeys(now time.Time, both bool) {
	fresh := [2][]byte{make([]byte, 32), make([]byte, 32)}
	for _, k := range fresh {
		if _, err := rand.Read(k); err != nil {
			return // the keys stand; the next hello tries again
		}
	}
	s.keys[1] = s.keys[0]
	if both {
		s.keys[1] = fresh[1]
	}
	s.keys[0] = fresh[0]
	if s.keyAt = s.keyAt.Add(cookieKeyLife); both {
		s.keyAt = now
	}
}

// open registers a session for the address key, whose hello — message seq in
// record rec — has brought its cookie back; s.mu is held.
func (s *Server) open(key string, seq int, rec uint64) *serverSession {
	if len(s.pending) >= maxPending {
		old := s.pending[0]
		s.forget(old)
		old.cancel()
		if s.evicted++; time.Since(s.toldAt) > time.Minute {
			log.Printf("srtp: %d handshakes unfinished behind their cookies: the oldest gives way, %d so far", maxPending, s.evicted)
			s.toldAt = time.Now()
		}
	}
	sess := &serverSession{key: key, seq: seq, rec: rec, dtlsCh: make(chan []byte, dtlsQueueLen), rtpCh: make(chan []byte, rtpQueueCap)}
	sess.ctx, sess.cancel = context.WithTimeout(context.Background(), s.patience)
	s.sessions[key] = sess
	s.pending = append(s.pending, sess)
	return sess
}

// settle takes sess off the unfinished; s.mu is held.
func (s *Server) settle(sess *serverSession) {
	if i := slices.Index(s.pending, sess); i >= 0 {
		s.pending = slices.Delete(s.pending, i, i+1)
	}
}

// forget drops sess, and only it: the address may have a successor by now.
// s.mu is held.
func (s *Server) forget(sess *serverSession) {
	s.settle(sess)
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
		patience: HandshakeTimeout,
	}
	for i := range s.keys {
		s.keys[i] = make([]byte, 32)
		if _, err := rand.Read(s.keys[i]); err != nil {
			_ = raw.Close()
			return nil, fmt.Errorf("srtpwrap: the cookies' key: %w", err)
		}
	}
	s.keyAt = time.Now()
	s.unfinished = teller{every: time.Minute, budget: tellPerMinute, what: "handshakes that did not finish"}
	go s.demux()
	return s, nil
}

// Addr returns the local UDP address.
func (s *Server) Addr() net.Addr { return s.raw.LocalAddr() }

// Accept blocks until a new session has finished its DTLS handshake. Behind
// Close it hands out nothing: a session that finished before and still waits
// here has been closed by Close, and a select that finds both it and the
// closed listener ready takes either.
func (s *Server) Accept(ctx context.Context) (net.Conn, error) {
	select {
	case c, ok := <-s.out:
		if !ok {
			return nil, io.EOF
		}
		if s.shut() {
			return nil, net.ErrClosed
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
		} else {
			sess.cancel() // an unfinished handshake: it would have stood on to its own end
		}
	}
	s.mu.Unlock()
	for _, w := range live {
		_ = w.Close()
	}
	return s.raw.Close()
}

// shut: Close has begun. Whoever registers or publishes a session asks under
// s.mu, which Close takes behind closing s.closed — so that session is either
// met by Close's walk or meets this; Accept asks it of a session it has just
// taken from the queue, which Close's walk has met or will.
func (s *Server) shut() bool {
	select {
	case <-s.closed:
		return true
	default:
		return false
	}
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
		s.mu.Lock()
		established := false
		sess, ok := s.sessions[key]
		if !ok {
			// Nobody has brought a cookie back from this address: only a
			// hello is heard from it, and nothing is kept for one.
			seq, rec, cookie, hello := helloOf(buf[:n])
			if !hello {
				s.mu.Unlock()
				continue
			}
			cur, prev := s.cookies(key, time.Now())
			if seq == 0 || !(hmac.Equal(cookie, cur) || hmac.Equal(cookie, prev)) {
				s.mu.Unlock()
				// A first hello is told its cookie — a repeated one too: its
				// cookie was lost on the way. A later hello with no cookie of
				// ours is nobody's, and is told nothing: an answer would reach
				// a client in the middle of its handshake and be taken for
				// another cookie exchange.
				if seq == 0 {
					_, _ = s.raw.WriteTo(cookieDatagram(cur, rec), src)
				}
				continue
			}
			if s.shut() { // Close has begun: nothing new
				s.mu.Unlock()
				continue
			}
			sess = s.open(key, seq, rec)
			s.mu.Unlock()
			go s.handshakeAndPublish(src, sess)
		} else {
			established = sess.wrap != nil
			s.mu.Unlock()
		}
		switch {
		case established && IsDTLS(buf[0]):
			if n = len(afterHandshake(buf[:n])); n == 0 {
				continue
			}
		case !established && IsRTP(buf[0]) && len(sess.rtpCh) >= earlyRTP:
			rtpQueueDrops.Add(1) // counted, not told: a line a packet is what a flood would write
			continue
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
			case sess.rtpCh <- pkt:
				// Sampled here rather than on a timer: the depth that matters
				// is the one an arriving packet finds, and a timer would mostly
				// sample the quiet gaps between bursts.
				noteRTPEnqueued(len(sess.rtpCh))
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
	dconn, err := dtls.Server(adapter, src, &dtls.Config{
		Certificates:         []tls.Certificate{s.cert},
		ExtendedMasterSecret: dtls.RequireExtendedMasterSecret,
		SRTPProtectionProfiles: []dtls.SRTPProtectionProfile{
			dtls.SRTP_AES128_CM_HMAC_SHA1_80,
		},
		HelloVerifiedSequence: sess.seq, // the demux has exchanged the cookie
		HelloVerifiedRecord:   sess.rec,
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
	wrap, err := newWrappedConn(s.raw, src, dconn, sess.rtpCh, false /*isClient*/, nil)
	if err != nil {
		log.Printf("srtpwrap: newWrappedConn failed for %s: %v", src, err)
		_ = dconn.Close()
		_ = adapter.Close()
		drop()
		return
	}
	wrap.onClose = drop
	s.mu.Lock()
	registered := s.sessions[sess.key] == sess && !s.shut()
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

func runDemuxFromPacketConn(ctx context.Context, raw net.PacketConn, dtlsCh, rtpCh chan<- []byte, established *atomic.Bool) {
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
		if IsDTLS(buf[0]) && established.Load() {
			if n = len(afterHandshake(buf[:n])); n == 0 {
				continue
			}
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

