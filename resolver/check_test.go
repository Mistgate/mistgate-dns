package resolver

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// forwarder answers every A query with 192.0.2.1 and says that there is no name under com.
func forwarder(t *testing.T) (string, *atomic.Int32) {
	var asked atomic.Int32
	return server(t, dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		asked.Add(1)
		m := answer(q, 60)
		if strings.HasSuffix(strings.ToLower(q.Question[0].Name), ".com.") {
			m.Answer, m.Rcode, m.Ns = nil, dns.RcodeNameError, []dns.RR{newZone("com.").soa(60)}
		}
		w.WriteMsg(m)
	})), &asked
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
	good, _ := forwarder(t)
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
}

func TestCheck(t *testing.T) {
	setFastTimeouts(t)
	l := newLab(t)
	comIP := l.reserve()
	l.serveAt(comIP, newZone("com."))
	alive := l.serveAt(l.reserve(), newZone(".").delegate("com.", 300, nsGlue{"ns.com.", comIP}))
	silent, _ := l.blackhole(l.reserve())
	good, _ := forwarder(t)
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
		after := r.Stats()
		after.UpstreamErrors = before.UpstreamErrors
		if after != before {
			t.Errorf("%s: the counters moved: %+v", tc.name, after)
		}
	}
}

func TestCheckEndsWithItsContext(t *testing.T) {
	l := newLab(t)
	dead, _ := l.blackhole(l.reserve())
	r := New(Options{Upstreams: []string{dead}})
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := r.Check(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("error %v", err)
	}
}
