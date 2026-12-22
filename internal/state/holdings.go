// Copyright Lu Heng (卢恒), heng.lu
// SPDX-License-Identifier: Apache-2.0

package state

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strconv"
)

type span struct {
	lo, hi num
	reg    Reg
}

// Holdings is one registry's registrations, searchable by number. Within one
// registry the ranges of a type never overlap.
type Holdings struct{ spans map[string][]span } // by type, ascending

// NewHoldings indexes registration lines.
func NewHoldings(lines []string) (*Holdings, error) {
	h := &Holdings{spans: map[string][]span{}}
	for _, l := range lines {
		r, err := ParseReg(l)
		if err != nil {
			return nil, err
		}
		lo, hi, err := r.span()
		if err != nil {
			return nil, err
		}
		h.spans[r.Type] = append(h.spans[r.Type], span{lo, hi, r})
	}
	for t, s := range h.spans {
		slices.SortFunc(s, func(a, b span) int { return a.lo.cmp(b.lo) })
		for i := 1; i < len(s); i++ {
			if !s[i-1].hi.less(s[i].lo) {
				return nil, fmt.Errorf("%s registrations overlap: %s and %s", t, s[i-1].reg.Line(), s[i].reg.Line())
			}
		}
	}
	return h, nil
}

func (n num) cmp(m num) int { return cmp.Or(cmp.Compare(n.hi, m.hi), cmp.Compare(n.lo, m.lo)) }

// overlapping returns the registrations of a type that touch lo..hi.
func (h *Holdings) overlapping(typ string, lo, hi num) []span {
	s := h.spans[typ]
	from := sort.Search(len(s), func(i int) bool { return !s[i].hi.less(lo) })
	to := from
	for to < len(s) && !hi.less(s[to].lo) {
		to++
	}
	return s[from:to]
}

// Overlapping returns the registrations that touch a prefix.
func (h *Holdings) Overlapping(p netip.Prefix) []Reg {
	typ, lo := "ipv4", numOf(p.Addr())
	hi := num{0, lo.lo + 1<<(32-min(p.Bits(), 32)) - 1}
	if p.Addr().Is6() {
		typ, hi = "ipv6", lo.lastOf(p.Bits())
	}
	var out []Reg
	for _, s := range h.overlapping(typ, lo, hi) {
		out = append(out, s.reg)
	}
	return out
}

// ASN returns the registration of an AS number.
func (h *Holdings) ASN(n uint32) (Reg, bool) {
	if s := h.overlapping("asn", num{0, uint64(n)}, num{0, uint64(n)}); len(s) == 1 {
		return s[0].reg, true
	}
	return Reg{}, false
}

// Addresses returns the delegated address blocks for which keep is true.
func (h *Holdings) Addresses(keep func(Reg) bool) []Reg {
	var out []Reg
	for _, t := range []string{"ipv4", "ipv6"} {
		for _, s := range h.spans[t] {
			if s.reg.Delegated() && keep(s.reg) {
				out = append(out, s.reg)
			}
		}
	}
	return out
}

// Prefixes is an address registration as the fewest CIDR prefixes.
func (r Reg) Prefixes() []netip.Prefix {
	lo, hi, err := r.span()
	if err != nil || r.Type == "asn" {
		return nil
	}
	return prefixes(lo, hi, r.Type == "ipv4")
}

// numbers writes the range lo..hi of a type the way operators do.
func numbers(typ string, lo, hi num) []string {
	if typ == "asn" {
		if lo == hi {
			return []string{"AS" + strconv.FormatUint(lo.lo, 10)}
		}
		return []string{"AS" + strconv.FormatUint(lo.lo, 10) + "-AS" + strconv.FormatUint(hi.lo, 10)}
	}
	var out []string
	for _, p := range prefixes(lo, hi, typ == "ipv4") {
		out = append(out, p.String())
	}
	return out
}
