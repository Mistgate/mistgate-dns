package resolver

import (
	"bufio"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"

	"github.com/miekg/dns"
)

const (
	blocklistHeader = "# mistgate blocklist 1"
	maxBlocklist    = 1_000_000 // names
	blockedTTL      = 60        // seconds: a name taken off the list works again soon
	maxListCNAMEs   = 16        // in one answer: each costs a lookup per label, for every client, even from the cache
)

// Blocklist is a set of names that are not resolved, each with everything below it, and of exceptions from it. It never
// changes, so any number of queries may use it. It keeps 8 bytes a name: the start of the SHA-256 of the name. In a list
// of a million names, an innocent name is taken for a listed one with a chance under 1 in 10^12.
type Blocklist struct{ block, allow []uint64 }

// ReadBlocklist reads the text form: the header line, comments that start with #, "name" to block and "@name" to allow
// whatever is blocked above or below it. Names are lower case, in punycode, of two labels at least, without the last dot.
func ReadBlocklist(r io.Reader) (*Blocklist, error) {
	s := bufio.NewScanner(r)
	if !s.Scan() || s.Text() != blocklistHeader {
		return nil, errors.Join(errors.New("not a blocklist of a known version"), s.Err())
	}
	l := new(Blocklist)
	for line := 2; s.Scan(); line++ {
		name := s.Text()
		if strings.HasPrefix(name, "#") {
			continue
		}
		list := &l.block
		if rest, ok := strings.CutPrefix(name, "@"); ok {
			name, list = rest, &l.allow
		}
		if !listable(name) {
			return nil, fmt.Errorf("line %d is not a name", line)
		}
		if len(l.block)+len(l.allow) == maxBlocklist {
			return nil, fmt.Errorf("more than %d names", maxBlocklist)
		}
		*list = append(*list, nameHash(name))
	}
	if err := s.Err(); err != nil {
		return nil, err
	}
	if len(l.block) == 0 {
		return nil, errors.New("the list is empty")
	}
	for _, list := range []*[]uint64{&l.block, &l.allow} {
		slices.Sort(*list)
		*list = slices.Clone(slices.Compact(*list)) // the clone has no spare room: the list stays for a day
	}
	return l, nil
}

func listable(name string) bool {
	if len(name) > 253 || !strings.Contains(name, ".") {
		return false
	}
	for label := range strings.SplitSeq(name, ".") {
		if label == "" || len(label) > 63 || strings.Trim(label, "abcdefghijklmnopqrstuvwxyz0123456789-_") != "" {
			return false
		}
	}
	return true
}

func nameHash(name string) uint64 {
	h := sha256.Sum256([]byte(name))
	return binary.BigEndian.Uint64(h[:])
}

// find looks up a name of a message and all names above it. An exception anywhere wins.
func (l *Blocklist) find(name string) (blocked, allowed bool) {
	if l == nil {
		return false, false
	}
	name = strings.ToLower(name)
	for off, end := 0, false; !end; off, end = dns.NextLabel(name, off) {
		h := nameHash(strings.TrimSuffix(name[off:], "."))
		if _, ok := slices.BinarySearch(l.allow, h); ok {
			return false, true
		}
		if !blocked {
			_, blocked = slices.BinarySearch(l.block, h)
		}
	}
	return blocked, false
}

// leadsToBlocked reports whether a CNAME of the answer points at a blocked name: trackers hide behind names of the site. An
// answer with more CNAMEs than any honest chain has counts as one, whatever the forwarder let through.
func (l *Blocklist) leadsToBlocked(m *dns.Msg) bool {
	n := 0
	for _, rr := range m.Answer {
		if c, ok := rr.(*dns.CNAME); ok {
			if n++; n > maxListCNAMEs {
				return true
			}
			if blocked, _ := l.find(c.Target); blocked {
				return true
			}
		}
	}
	return false
}

// blockedAnswer sends a browser nowhere at once. For other types there is no such record rather than no such name, which
// would contradict the address and is remembered for every type (RFC 2308, section 5).
func blockedAnswer(q *dns.Msg) *dns.Msg {
	m := response(q, dns.RcodeSuccess)
	d := q.Question[0]
	hdr := dns.RR_Header{Name: d.Name, Rrtype: d.Qtype, Class: d.Qclass, Ttl: blockedTTL}
	switch d.Qtype {
	case dns.TypeA:
		m.Answer = []dns.RR{&dns.A{Hdr: hdr, A: net.IPv4zero}}
	case dns.TypeAAAA:
		m.Answer = []dns.RR{&dns.AAAA{Hdr: hdr, AAAA: net.IPv6zero}}
	default:
		hdr.Rrtype = dns.TypeSOA
		m.Ns = []dns.RR{&dns.SOA{Hdr: hdr, Ns: "localhost.", Mbox: "nobody.invalid.", Serial: 1, Refresh: 3600, Retry: 1200, Expire: 604800, Minttl: blockedTTL}}
	}
	return m
}
