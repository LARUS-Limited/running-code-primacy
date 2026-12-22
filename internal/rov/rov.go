// Copyright Lu Heng (卢恒), heng.lu
// SPDX-License-Identifier: Apache-2.0

// Package rov is route origin validation as RFC 6811 section 2 defines it.
package rov

import (
	"cmp"
	"iter"
	"net/netip"
	"slices"
	"sort"

	"runningcode/internal/state"
)

// Status is a validation state of RFC 6811.
type Status string

const (
	Valid    Status = "Valid"
	Invalid  Status = "Invalid"
	NotFound Status = "NotFound"
)

// Route is a prefix with the AS that originates it.
type Route struct {
	Prefix netip.Prefix
	Origin uint32
}

// Compare orders routes by prefix, then origin.
func Compare(a, b Route) int {
	return cmp.Or(ComparePrefix(a.Prefix, b.Prefix), cmp.Compare(a.Origin, b.Origin))
}

// ComparePrefix orders prefixes by address, the shorter first.
func ComparePrefix(a, b netip.Prefix) int {
	return cmp.Or(a.Addr().Compare(b.Addr()), cmp.Compare(a.Bits(), b.Bits()))
}

// Table holds VRPs so that those covering a prefix, or inside it, are found fast.
type Table struct {
	VRPs   []state.VRP
	by     map[netip.Prefix][]int32
	order  []int32 // indexes into VRPs, in prefix order
	v4, v6 []int   // the prefix lengths in use, ascending
}

// New builds a table. Results refer to VRPs by their index in vrps.
func New(vrps []state.VRP) *Table {
	t := &Table{VRPs: vrps, by: make(map[netip.Prefix][]int32, len(vrps)), order: make([]int32, len(vrps))}
	var used [2][129]bool
	for i, v := range vrps {
		t.by[v.Prefix] = append(t.by[v.Prefix], int32(i))
		t.order[i] = int32(i)
		family := 0
		if v.Prefix.Addr().Is6() {
			family = 1
		}
		used[family][v.Prefix.Bits()] = true
	}
	for bits := range used[0] {
		if used[0][bits] {
			t.v4 = append(t.v4, bits)
		}
		if used[1][bits] {
			t.v6 = append(t.v6, bits)
		}
	}
	slices.SortFunc(t.order, func(a, b int32) int { return ComparePrefix(vrps[a].Prefix, vrps[b].Prefix) })
	return t
}

// Covering yields the VRPs whose prefix equals or contains p, the shortest first.
func (t *Table) Covering(p netip.Prefix) iter.Seq[int] {
	return func(yield func(int) bool) {
		lengths := t.v4
		if p.Addr().Is6() {
			lengths = t.v6
		}
		for _, bits := range lengths {
			if bits > p.Bits() {
				return
			}
			q, _ := p.Addr().Prefix(bits)
			for _, i := range t.by[q] {
				if !yield(int(i)) {
					return
				}
			}
		}
	}
}

// Within yields the VRPs whose prefix lies inside p and is longer than p.
func (t *Table) Within(p netip.Prefix) iter.Seq[int] {
	return func(yield func(int) bool) {
		from := sort.Search(len(t.order), func(i int) bool { return ComparePrefix(t.VRPs[t.order[i]].Prefix, p) > 0 })
		for _, i := range t.order[from:] {
			if !p.Contains(t.VRPs[i].Prefix.Addr()) {
				return
			}
			if !yield(int(i)) {
				return
			}
		}
	}
}

// Validate gives the state of a route. VRPs marked in gone are treated as absent;
// a nil gone means all are present.
func (t *Table) Validate(r Route, gone []bool) Status {
	status := NotFound
	for i := range t.Covering(r.Prefix) {
		if gone != nil && gone[i] {
			continue
		}
		// No route is ever matched by a VRP for AS 0 (RFC 6811, RFC 6483 section 4).
		if v := t.VRPs[i]; v.ASN == r.Origin && v.ASN != 0 && r.Prefix.Bits() <= v.MaxLen {
			return Valid
		}
		status = Invalid
	}
	return status
}
