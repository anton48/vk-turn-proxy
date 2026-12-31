package srtpwrap

import (
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// parking parks one datagram its client writes — the next one once armed —
// inside the socket until release.
type parking struct {
	net.PacketConn
	armed   atomic.Bool
	parked  chan struct{}
	release chan struct{}
}

func (p *parking) WriteTo(b []byte, a net.Addr) (int, error) {
	if p.armed.CompareAndSwap(true, false) {
		close(p.parked)
		<-p.release
	}
	return p.PacketConn.WriteTo(b, a)
}

func within(t *testing.T, what string, ch <-chan struct{}) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatalf("never: %s", what)
	}
}

// A session ends for the other side by the goodbye, so the goodbye must go
// out. pion's Close stopped its own reader first; the reader, stopped, closed
// the connection for its own part, the socket's wrapper refused every write
// from then on, and a goodbye that came a moment behind it was never sent —
// about one close in forty behind a quiet moment, and the other side waited
// out its own staleness. The fork writes the goodbye first. Staged: a write
// parked in the socket holds the connection's lock, so the goodbye waits
// behind it while whatever Close does before it goes on.
func TestTheGoodbyeIsWrittenBeforeItsReaderIsStopped(t *testing.T) {
	srv := listenLocal(t)
	p := &parking{PacketConn: socket(t), parked: make(chan struct{}), release: make(chan struct{})}
	client, server := dial(t, srv, p, "a client over a socket that can park a write")
	talk(t, client, server)

	p.armed.Store(true)
	wrote, closed := make(chan struct{}), make(chan struct{})
	go func() {
		_, _ = client.(*wrappedConn).dtlsConn.Write([]byte{0}) // a stray record: the server's watcher passes it by
		close(wrote)
	}()
	within(t, "the write parked in the socket", p.parked)
	go func() {
		_ = client.Close()
		close(closed)
	}()
	time.Sleep(100 * time.Millisecond) // Close goes as far as it can behind the parked write
	close(p.release)
	within(t, "the parked write's return", wrote)
	within(t, "Close's return", closed)
	wantEnd(t, "the server, behind a client's Close that had to wait for the socket", server)
}
