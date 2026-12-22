package resolver

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// forwarder answers every A query with 192.0.2.1 and says that there is no name under com. names is called with each name.
func forwarder(t *testing.T, names func(string)) string {
	return server(t, dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		if names != nil {
			names(q.Question[0].Name)
		}
		m := answer(q, 60)
		if strings.HasSuffix(strings.ToLower(q.Question[0].Name), ".com.") {
			m.Answer, m.Rcode, m.Ns = nil, dns.RcodeNameError, []dns.RR{newZone("com.").soa(60)}
		}
		w.WriteMsg(m)
	}))
}

func TestNoRecursionAsksForwardersOnly(t *testing.T) {
	l := newLab(t)
	root, asked := l.blackhole(l.reserve())
	// What a provider's resolver says about a blocked name does not win over a forwarder that knows better.
	liar := server(t, dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg)
		m.SetRcode(q, dns.RcodeNameError)
		w.WriteMsg(m)
	}))
	good := forwarder(t, nil)
	opts := l.options(root)
	opts.NoRecursion, opts.Fallback = true, []string{liar, good}
	r := New(opts)
	if m := resolve(t, r, "www.example.", dns.TypeA); !hasA(m, "www.example.", "192.0.2.1") {
		t.Errorf("the answer: %v", m)
	}
	c, err := r.Check(context.Background())
	if err != nil || c.Fallback {
		t.Errorf("check: %+v, %v", c, err)
	}
	if n := asked.Load(); n != 0 {
		t.Errorf("the root was asked %d times", n)
	}
	if s := r.Stats(); s.Recursions != 0 || s.Fallbacks != 1 {
		t.Errorf("%d recursions, %d fallbacks", s.Recursions, s.Fallbacks)
	}
	// Nobody to ask is no reason to ask the root.
	alone := l.options(root)
	alone.NoRecursion = true
	r = New(alone)
	if m := resolve(t, r, "www.example.", dns.TypeA); m.Rcode != dns.RcodeServerFailure {
		t.Errorf("without forwarders: %v", m)
	}
	if _, err := r.Check(context.Background()); err == nil {
		t.Error("the check passes without forwarders")
	}
	if n := asked.Load(); n != 0 {
		t.Errorf("the root was asked %d times in the end", n)
	}
}

func TestCheck(t *testing.T) {
	setFastTimeouts(t)
	l := newLab(t)
	comIP := l.reserve()
	l.serveAt(comIP, newZone("com."))
	alive := l.serveAt(l.reserve(), newZone(".").delegate("com.", 300, nsGlue{"ns.com.", comIP}))
	silent, _ := l.blackhole(l.reserve())
	good := forwarder(t, nil)
	dead, _ := l.blackhole(l.reserve())
	for _, tc := range []struct {
		name     string
		root     string
		opts     Options
		tripped  bool
		fallback bool
		ok       bool
	}{
		{name: "recursion", root: alive, opts: Options{Fallback: []string{good}}, ok: true},
		{name: "recursion, no fallback", root: alive, ok: true},
		{name: "silent roots", root: silent, opts: Options{Fallback: []string{good}}, fallback: true, ok: true},
		{name: "after many failures", root: alive, opts: Options{Fallback: []string{good}}, tripped: true, fallback: true, ok: true},
		{name: "silent roots, no fallback", root: silent},
		{name: "nobody", root: silent, opts: Options{Fallback: []string{dead}}, fallback: true},
		{name: "the owner's server", root: silent, opts: Options{Upstreams: []string{good}, Fallback: []string{good}}, ok: true},
		{name: "the owner's dead server", root: alive, opts: Options{Upstreams: []string{dead}, Fallback: []string{good}}},
	} {
		opts := l.options(tc.root)
		opts.Upstreams, opts.Fallback = tc.opts.Upstreams, tc.opts.Fallback
		r := New(opts)
		if tc.tripped {
			r.rec.breaker.until = time.Now().Add(time.Hour)
		}
		before := r.Stats()
		c, err := r.Check(context.Background())
		if (err == nil) != tc.ok || c.Fallback != tc.fallback {
			t.Errorf("%s: %+v, %v", tc.name, c, err)
		}
		if waited := tc.root == silent && tc.opts.Upstreams == nil; waited && c.Took < recursionTimeout {
			t.Errorf("%s: silent roots took %v", tc.name, c.Took)
		}
		for _, slot := range r.rec.breaker.slots {
			if slot.total != 0 {
				t.Errorf("%s: the check counts for the breaker", tc.name)
			}
		}
		after := r.Stats()
		after.UpstreamErrors = before.UpstreamErrors
		if after != before {
			t.Errorf("%s: the counters moved: %+v", tc.name, after)
		}
	}
}

// The check goes past the cache, and past those of the forwarders: each asks for another name.
func TestCheckAsksForANewNameEachTime(t *testing.T) {
	var mu sync.Mutex
	names := make(map[string]bool)
	r := New(Options{CacheBytes: 1 << 20, Upstreams: []string{forwarder(t, func(name string) {
		mu.Lock()
		defer mu.Unlock()
		names[strings.ToLower(name)] = true
	})}})
	for range 3 {
		if _, err := r.Check(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if len(names) != 3 {
		t.Errorf("3 checks asked for %d names", len(names))
	}
}

func TestCheckEndsWithItsContext(t *testing.T) {
	l := newLab(t)
	dead, _ := l.blackhole(l.reserve())
	r := New(Options{Upstreams: []string{dead}})
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := r.Check(ctx); err == nil {
		t.Error("nobody answered and the check passes")
	}
	if took := time.Since(start); took > 1400*time.Millisecond { // one attempt of a forwarder alone is 1.5 s
		t.Errorf("it took %v", took)
	}
}
