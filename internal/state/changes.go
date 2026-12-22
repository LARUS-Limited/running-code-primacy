// Copyright Lu Heng (卢恒), heng.lu
// SPDX-License-Identifier: Apache-2.0

package state

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// Change is one event of the day, told by number instead of by line: a range that
// is split, merged or listed under a new holder label is not a withdrawal.
type Change struct {
	Class    string // reg or vrp
	Registry string
	Kind     string // one of Kinds
	What     string // the prefix, AS number or VRP
	Detail   string
}

// Kinds in the order reports use.
//
//	added      delegated (or validated) today, not yesterday
//	withdrawn  delegated (or validated) yesterday, not today
//	changed    still there, with another country code, date, status or maximum length
//	moved-in   delegated by another registry yesterday
//	moved-out  delegated by another registry today
//	relabelled only the holder label differs: another resource joined or left the holder
//	pool       undelegated yesterday and today, listed differently
var Kinds = []string{"added", "withdrawn", "changed", "moved-in", "moved-out", "relabelled", "pool"}

// Changes explains the difference d between a and b.
func Changes(a, b *State, d Diff) ([]Change, error) {
	var (
		gone, come = map[string][]string{}, map[string][]string{} // by registry.class
		out        []Change
		old, new   = map[string]*Holdings{}, map[string]*Holdings{}
	)
	for _, l := range d {
		class, line, _ := strings.Cut(l[2:], " ")
		registry, _, _ := strings.Cut(line, "|")
		if key := registry + "." + class; l[0] == '-' {
			gone[key] = append(gone[key], line)
		} else {
			come[key] = append(come[key], line)
		}
	}
	for _, r := range Registries {
		var err error
		if old[r], err = NewHoldings(a.Component(r, "reg").Lines); err != nil {
			return nil, err
		}
		if new[r], err = NewHoldings(b.Component(r, "reg").Lines); err != nil {
			return nil, err
		}
	}
	elsewhere := func(all map[string]*Holdings, self, typ string, lo, hi num) string {
		for _, r := range Registries {
			if r == self {
				continue
			}
			for _, s := range all[r].overlapping(typ, lo, hi) {
				if s.reg.Delegated() {
					return r
				}
			}
		}
		return ""
	}
	for _, r := range Registries {
		was, err := NewHoldings(gone[r+".reg"])
		if err != nil {
			return nil, err
		}
		is, err := NewHoldings(come[r+".reg"])
		if err != nil {
			return nil, err
		}
		for _, typ := range []string{"asn", "ipv4", "ipv6"} {
			for _, p := range pieces(was.spans[typ], is.spans[typ]) {
				c := Change{Class: "reg", Registry: r}
				o, n := p.old != nil && p.old.Delegated(), p.new != nil && p.new.Delegated()
				switch {
				case o && n && p.old.terms() == p.new.terms() && p.old.Holder == p.new.Holder:
					continue // only the borders of the listed range moved
				case o && n && p.old.terms() == p.new.terms():
					c.Kind, c.Detail = "relabelled", p.old.Holder+" -> "+p.new.Holder
				case o && n:
					c.Kind, c.Detail = "changed", p.old.terms()+" -> "+p.new.terms()
				case o:
					c.Kind, c.Detail = "withdrawn", p.old.terms()
					if x := elsewhere(new, r, typ, p.lo, p.hi); x != "" {
						c.Kind, c.Detail = "moved-out", "now at "+x
					}
				case n:
					c.Kind, c.Detail = "added", p.new.terms()
					if x := elsewhere(old, r, typ, p.lo, p.hi); x != "" {
						c.Kind, c.Detail = "moved-in", "from "+x
					}
				default:
					c.Kind, c.Detail = "pool", p.old.terms()+" -> "+p.new.terms()
				}
				for _, what := range numbers(typ, p.lo, p.hi) {
					c.What = what
					out = append(out, c)
				}
			}
		}
		// VRPs: one event per prefix and origin; a new maximum length is a change.
		lens := map[string][2][]string{}
		for side, lines := range [][]string{gone[r+".vrp"], come[r+".vrp"]} {
			for _, l := range lines {
				v, err := ParseVRP(l)
				if err != nil {
					return nil, err
				}
				key := v.Prefix.String() + " AS" + strconv.FormatUint(uint64(v.ASN), 10)
				x := lens[key]
				x[side] = append(x[side], strconv.Itoa(v.MaxLen))
				lens[key] = x
			}
		}
		keys := make([]string, 0, len(lens))
		for k := range lens {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			x := lens[k]
			c := Change{Class: "vrp", Registry: r, What: k, Kind: "changed",
				Detail: "maxLength " + strings.Join(x[0], ",") + " -> " + strings.Join(x[1], ",")}
			if len(x[0]) == 0 {
				c.Kind, c.Detail = "added", "maxLength "+strings.Join(x[1], ",")
			} else if len(x[1]) == 0 {
				c.Kind, c.Detail = "withdrawn", "maxLength "+strings.Join(x[0], ",")
			}
			out = append(out, c)
		}
	}
	return out, nil
}

// terms is what a registry says about a range, without the holder.
func (r *Reg) terms() string {
	if r == nil {
		return "not listed"
	}
	return strings.TrimSpace(r.Status + " " + r.CC + " " + r.Date)
}

type piece struct {
	lo, hi   num
	old, new *Reg
}

// pieces cuts two ascending lists of ranges at every border of either.
func pieces(a, b []span) []piece {
	var out []piece
	var at num // the next number to look at
	for len(a) > 0 || len(b) > 0 {
		// Skip ahead to the next range that is still open.
		lo := num{^uint64(0), ^uint64(0)}
		for _, s := range [][]span{a, b} {
			if len(s) > 0 {
				start := s[0].lo
				if start.less(at) {
					start = at
				}
				if start.less(lo) {
					lo = start
				}
			}
		}
		p := piece{lo: lo, hi: num{^uint64(0), ^uint64(0)}}
		for i, s := range [][]span{a, b} {
			if len(s) == 0 {
				continue
			}
			end := s[0].hi
			if lo.less(s[0].lo) {
				end = s[0].lo.prev() // this one starts later
			} else if i == 0 {
				p.old = &s[0].reg
			} else {
				p.new = &s[0].reg
			}
			if end.less(p.hi) {
				p.hi = end
			}
		}
		out = append(out, p)
		at = p.hi.next()
		if len(a) > 0 && !p.hi.less(a[0].hi) {
			a = a[1:]
		}
		if len(b) > 0 && !p.hi.less(b[0].hi) {
			b = b[1:]
		}
	}
	return out
}

// Report writes the changes as text: a table of counts, then every change.
func Report(from, to string, changes []Change) string {
	count := map[string]int{}
	for _, c := range changes {
		count[c.Class+c.Registry+c.Kind]++
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s compared with %s\n\n%-8s %-5s", to, from, "registry", "class")
	for _, k := range Kinds {
		fmt.Fprintf(&b, " %10s", k)
	}
	b.WriteByte('\n')
	for _, r := range Registries {
		for _, class := range Classes {
			fmt.Fprintf(&b, "%-8s %-5s", r, class)
			for _, k := range Kinds {
				fmt.Fprintf(&b, " %10d", count[class+r+k])
			}
			b.WriteByte('\n')
		}
	}
	b.WriteByte('\n')
	for _, c := range changes {
		fmt.Fprintf(&b, "%-10s %-8s %-4s %s  %s\n", c.Kind, c.Registry, c.Class, c.What, c.Detail)
	}
	return b.String()
}
