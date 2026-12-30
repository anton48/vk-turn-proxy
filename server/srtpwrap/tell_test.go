package srtpwrap

import (
	"log"
	"os"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// logLines stands in for the log's output and keeps what was written.
type logLines struct {
	mu    sync.Mutex
	lines []string
}

func (l *logLines) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, string(p))
	return len(p), nil
}

func (l *logLines) count() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.lines)
}

func (l *logLines) last() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.lines) == 0 {
		return ""
	}
	return l.lines[len(l.lines)-1]
}

func captureLog(t *testing.T) *logLines {
	t.Helper()
	l := &logLines{}
	log.SetOutput(l)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	return l
}

// The first few events of a period have a line each, the rest one line between
// them when the period ends, and the next period begins anew.
func TestTheTellerCountsBeyondItsBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lines := captureLog(t)
		tl := &teller{every: time.Minute, budget: 3, what: "things"}
		allowed := 0
		for i := 0; i < 10; i++ {
			if tl.allow() {
				allowed++
			}
			time.Sleep(time.Second)
		}
		if allowed != 3 || lines.count() != 0 {
			t.Fatalf("ten events in ten seconds: %d allowed and %d summary lines, want 3 and none yet", allowed, lines.count())
		}
		time.Sleep(49 * time.Second) // the 59th second of the period
		synctest.Wait()
		if lines.count() != 0 {
			t.Fatalf("a summary before the period's end: %q", lines.last())
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if lines.count() != 1 || !strings.Contains(lines.last(), " 7 more things ") {
			t.Fatalf("at the period's end: %d lines, the last %q; want one, of the 7 counted", lines.count(), lines.last())
		}
		if !tl.allow() {
			t.Fatal("the next period's first event was counted, not told")
		}
		time.Sleep(3 * time.Minute)
		synctest.Wait()
		if lines.count() != 1 {
			t.Fatalf("a summary with nothing counted: %q", lines.last())
		}
	})
}

// What is counted behind one summary has the next one ahead of it.
func TestEveryCountedEventIsSummed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lines := captureLog(t)
		tl := &teller{every: time.Minute, budget: 1, what: "things"}
		for period := 1; period <= 3; period++ {
			for i := 0; i < 5; i++ {
				tl.allow()
			}
			time.Sleep(time.Minute)
			synctest.Wait()
			if lines.count() != period || !strings.Contains(lines.last(), " 4 more things ") {
				t.Fatalf("period %d: %d lines, the last %q; want %d, each of 4", period, lines.count(), lines.last(), period)
			}
		}
	})
}

// A stopped teller neither tells nor sums.
func TestAStoppedTellerSaysNothing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lines := captureLog(t)
		tl := &teller{every: time.Minute, budget: 1, what: "things"}
		tl.allow()
		tl.allow() // counted: a summary is owed
		tl.stop()
		if tl.allow() {
			t.Fatal("a stopped teller allowed a line")
		}
		time.Sleep(5 * time.Minute)
		synctest.Wait()
		if lines.count() != 0 {
			t.Fatalf("a stopped teller summed: %q", lines.last())
		}
	})
}
