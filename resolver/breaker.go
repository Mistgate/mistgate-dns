package resolver

import (
	"sync"
	"time"
)

// Tunables. They are variables so tests can shorten them.
var (
	breakerWindow = 30 * time.Second // recursions are counted over this window
	breakerHold   = 60 * time.Second // recursion is skipped for this long once the breaker trips
	breakerCheck  = 5 * time.Second  // recursion is checked no more often than this while lookups fail
)

const (
	breakerMin     = 20 // recursions needed in the window before the breaker may trip
	breakerPercent = 50 // check recursion when more than this share of them failed
	breakerSlots   = 30 // the window is kept as this many time slots, so a record costs O(slots), not O(queries)
)

// breaker stops recursion for a while when it keeps failing, so a client does not wait for a dead recursion path on
// every query.
type breaker struct {
	mu    sync.Mutex
	slots [breakerSlots]struct {
		id            int64 // which slot of time this counts; stale slots are reset on use
		total, failed int
	}
	until    time.Time
	checking bool      // a check of recursion is running
	next     time.Time // when recursion may be checked again
	trips    uint64
}

// open reports whether recursion may be tried now.
func (b *breaker) open(now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return !now.Before(b.until)
}

// record notes one recursion outcome and says whether recursion has to be checked: the window holds enough recent
// failures, and it was not checked just now. The caller then has to call checked. The failures alone prove nothing: one
// client asking for the names of a broken zone makes any number of them, and recursion is skipped for everyone.
func (b *breaker) record(now time.Time, failed bool) (check bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	width := breakerWindow / breakerSlots
	if width <= 0 {
		width = 1
	}
	id := now.UnixNano() / int64(width)
	s := &b.slots[id%breakerSlots]
	if s.id != id {
		s.id, s.total, s.failed = id, 0, 0
	}
	s.total++
	if failed {
		s.failed++
	}
	total, failures := 0, 0
	for i := range b.slots {
		if id-b.slots[i].id < breakerSlots {
			total += b.slots[i].total
			failures += b.slots[i].failed
		}
	}
	if total < breakerMin || failures*100 <= total*breakerPercent || now.Before(b.until) || now.Before(b.next) || b.checking {
		return false
	}
	b.checking = true
	return true
}

// checked ends the check that record asked for. If recursion does not work, it is skipped from now on, for breakerHold.
func (b *breaker) checked(now time.Time, works bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.checking, b.next = false, now.Add(breakerCheck)
	if !works {
		b.until = now.Add(breakerHold)
		b.trips++
	}
}

func (b *breaker) count() uint64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.trips
}
