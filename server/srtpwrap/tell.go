package srtpwrap

import (
	"log"
	"sync"
	"time"
)

// tellPerMinute is how many failed handshakes a minute get a line of their own.
// A stranger can begin as many handshakes as it likes and leave each to run out,
// so the line cannot be had for every one; and it cannot be dropped either —
// it names the address, which is what a server's log is joined to a client's
// by when a relay carries the client's packets here and nothing back. Sixty
// covers a client whose every connection fails at once and bounds the log at a
// line a second.
const tellPerMinute = 60

// teller rations a log line: the first budget events of a period are told one
// by one, the rest are counted and told in one line when the period ends.
type teller struct {
	every  time.Duration
	budget int
	what   string

	mu      sync.Mutex
	since   time.Time   // the period's beginning
	told    int         // told one by one in it
	untold  int         // counted since the last summary
	timer   *time.Timer // set while a summary is owed
	stopped bool
}

// allow reports whether this event may have its own line; if not, it is counted.
func (t *teller) allow() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.stopped {
		return false
	}
	now := time.Now()
	if now.Sub(t.since) >= t.every {
		t.since, t.told = now, 0
	}
	if t.told < t.budget {
		t.told++
		return true
	}
	t.untold++
	if t.timer == nil {
		t.timer = time.AfterFunc(t.since.Add(t.every).Sub(now), t.sum)
	}
	return false
}

// sum tells what was counted. Every counted event has a summary ahead of it:
// it either found the timer set or set it.
func (t *teller) sum() {
	t.mu.Lock()
	n, stopped := t.untold, t.stopped
	t.untold, t.timer = 0, nil
	t.mu.Unlock()
	if n > 0 && !stopped {
		log.Printf("srtp: %d more %s in the last %v, not told one by one", n, t.what, t.every)
	}
}

// stop ends the telling: a closed server's handshakes fail by the dozen.
func (t *teller) stop() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.stopped = true
	if t.timer != nil {
		t.timer.Stop()
		t.timer = nil
	}
}
