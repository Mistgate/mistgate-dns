package resolver

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// rawMsg is an answer built by hand, so that its names can be two-byte pointers.
type rawMsg struct{ b []byte }

func newRaw(q *dns.Msg) *rawMsg {
	m := new(dns.Msg)
	m.SetReply(q)
	m.Authoritative = true
	return &rawMsg{pack(m)}
}

// add appends a record and returns the offset of its data; section is the offset of the section's counter: 6 answer,
// 8 authority, 10 additional.
func (r *rawMsg) add(section int, owner []byte, rrtype uint16, data []byte) int {
	binary.BigEndian.PutUint16(r.b[section:], binary.BigEndian.Uint16(r.b[section:])+1)
	r.b = append(r.b, owner...)
	r.b = binary.BigEndian.AppendUint16(r.b, rrtype)
	r.b = append(r.b, 0, 1, 0, 0, 14, 16) // IN, one hour
	r.b = binary.BigEndian.AppendUint16(r.b, uint16(len(data)))
	off := len(r.b)
	r.b = append(r.b, data...)
	return off
}

func pointer(off int) []byte { return []byte{0xc0 | byte(off>>8), byte(off)} }

func wireName(s string) []byte {
	b := make([]byte, 256)
	n, err := dns.PackDomainName(s, b, 0, nil, false)
	if err != nil {
		panic(err)
	}
	return b[:n]
}

// longName is 250 bytes below evil. on the wire and about a kilobyte once unpacked.
func longName() []byte {
	label := append([]byte{60}, bytes.Repeat([]byte{1}, 60)...)
	return append(bytes.Repeat(label, 4), wireName("evil.")...)
}

// A recursion that follows a CNAME to a server that never answers waits for seconds. What it holds meanwhile has to be
// small whatever the answer with the CNAME was.
func TestWaitingRecursionsHoldLittle(t *testing.T) {
	old := recursionTimeout
	recursionTimeout = 10 * time.Second
	t.Cleanup(func() { recursionTimeout = old })
	l := newLab(t)
	rootIP, evilIP, deadIP := l.reserve(), l.reserve(), l.reserve()
	_, waiting := l.blackhole(deadIP)
	l.serveAt(evilIP, dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		if w.LocalAddr().Network() == "udp" {
			m := new(dns.Msg)
			m.SetReply(q)
			m.Truncated = true
			w.WriteMsg(m)
			return
		}
		r := newRaw(q)
		name := strings.ToLower(q.Question[0].Name)
		if strings.HasSuffix(name, "dead.evil.") {
			r.add(8, wireName("dead.evil."), dns.TypeNS, wireName("ns.dead.evil."))
			r.add(10, wireName("ns.dead.evil."), dns.TypeA, netip.MustParseAddr(deadIP).AsSlice())
		} else {
			r.add(6, pointer(12), dns.TypeCNAME, wireName("w"+dns.SplitDomainName(name)[0]+".dead.evil."))
			tail := make([]byte, 20)
			off := r.add(8, wireName("evil."), dns.TypeSOA, append(append(longName(), 0), tail...))
			for i := 1; i < maxAuthority; i++ {
				r.add(8, wireName("evil."), dns.TypeSOA, append(append(pointer(off), pointer(off)...), tail...))
			}
		}
		w.Write(r.b)
	}))
	root := newZone(".")
	root.delegate("evil.", 3600, nsGlue{"ns.evil.", evilIP})
	r := New(l.options(l.serveAt(rootIP, root)))
	heap := func() int64 {
		runtime.GC()
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return int64(m.HeapAlloc)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	const n = 200
	before := heap()
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		q := new(dns.Msg)
		q.SetQuestion(fmt.Sprintf("c%d.evil.", i), dns.TypeA)
		wg.Add(1)
		go func() { defer wg.Done(); r.recurse(ctx, q) }()
	}
	for end := time.Now().Add(4 * time.Second); waiting.Load() < n && time.Now().Before(end); {
		time.Sleep(5 * time.Millisecond)
	}
	reached, held := waiting.Load(), heap()-before
	t.Logf("%d recursions wait and hold %d KB each", reached, held>>10/n)
	if reached < n {
		t.Errorf("only %d recursions reached the silent server", reached)
	}
	if held > n*64<<10 {
		t.Errorf("held %d bytes", held)
	}
	cancel()
	wg.Wait()
}

func TestAuthorityLimit(t *testing.T) {
	q := new(dns.Msg)
	q.SetQuestion("x.evil.", dns.TypeA)
	r := newRaw(q)
	for i := 0; i < maxAuthority; i++ {
		r.add(8, wireName("evil."), dns.TypeNS, wireName("ns.evil."))
	}
	if !plausibleReply(r.b) {
		t.Error("an answer at the limit was refused")
	}
	r.add(8, wireName("evil."), dns.TypeNS, wireName("ns.evil."))
	if plausibleReply(r.b) {
		t.Error("an answer over the limit was accepted")
	}
}

func TestExpiryMapIsBounded(t *testing.T) {
	e := newExpiryMap(8)
	until := time.Now().Add(time.Hour)
	for i := 0; i < 100; i++ {
		k := fmt.Sprint(i)
		if e.set(k, until); len(e.m) > 8 || !e.live(k, time.Now()) {
			t.Fatalf("%d entries, the new one kept: %v", len(e.m), e.live(k, time.Now()))
		}
	}
}
