// Copyright Lu Heng (卢恒), heng.lu
// SPDX-License-Identifier: Apache-2.0

package continuity

import (
	"cmp"
	"net/netip"
	"slices"

	"runningcode/internal/rov"
	"runningcode/internal/slurm"
	"runningcode/internal/state"
)

// bare is a VRP as a router sees it: without its trust anchor.
func bare(v state.VRP) state.VRP {
	v.TA = ""
	return v
}

// set takes the VRPs of one registry, or of all of them if registry is empty.
func set(vrps []state.VRP, registry string) map[state.VRP]bool {
	m := make(map[state.VRP]bool, len(vrps))
	for _, v := range vrps {
		if registry == "" || v.TA == registry {
			m[bare(v)] = true
		}
	}
	return m
}

// Recovery is a SLURM file and what it is made of.
type Recovery struct {
	File   *slurm.File
	Own    []state.VRP // VRPs of the network asked for
	Zero   []state.VRP // VRPs for AS 0 that were there before, over the same addresses
	Others []state.VRP // VRPs of other networks that have to come back with them
	Newer  []state.VRP // VRPs of other networks over the same addresses that are newer than the state
}

// Recover makes the SLURM file that leads from the VRPs relying parties hold now
// back to those of the last intact state, for one network or (asn nil) for all.
// Given a registry, it undoes only what happened there: what the others changed
// since stays.
//
// VRPs that went are asserted. Bringing back only the network's own would turn
// other networks' routes inside its prefixes from NotFound to Invalid, so every
// lost VRP that shares routes with an asserted one is asserted as well.
//
// Holders sign for AS 0 too, to close addresses they do not announce. Such VRPs
// over the addresses of interest come back as they were; new ones are filtered.
// New VRPs for a routable AS are not: each may be a rival's or a customer's, which
// only the network can tell. They are listed in Newer. Its own routes are Valid
// either way.
func Recover(before, now []state.VRP, registry string, asn *uint32, interest []netip.Prefix, comment string) *Recovery {
	was, is := set(before, ""), set(now, "")
	var lost []state.VRP
	for v := range set(before, registry) {
		if !is[v] {
			lost = append(lost, v)
		}
	}
	slices.SortFunc(lost, compareVRP)

	back := map[state.VRP]bool{}
	var queue []state.VRP
	assert := func(v state.VRP) {
		if !back[v] {
			back[v] = true
			queue = append(queue, v)
		}
	}
	for _, v := range lost {
		if asn == nil || v.ASN == *asn || v.ASN == 0 && touches(interest, v.Prefix) {
			assert(v)
		}
	}
	if asn != nil {
		t := rov.New(lost)
		for len(queue) > 0 {
			a := queue[0]
			queue = queue[1:]
			for _, near := range []func(func(int) bool){t.Covering(a.Prefix), t.Within(a.Prefix)} {
				for i := range near {
					// They share a route when v authorises some prefix that a covers.
					if v := lost[i]; v.ASN != 0 && max(a.Prefix.Bits(), v.Prefix.Bits()) <= v.MaxLen {
						assert(v)
					}
				}
			}
		}
	}

	stays := map[state.VRP]bool{} // what another registry says now
	if registry != "" {
		for _, v := range now {
			if v.TA != registry {
				stays[bare(v)] = true
			}
		}
	}
	var filters []slurm.Filter
	r := &Recovery{}
	for v := range is {
		switch {
		case was[v] || asn != nil && !touches(interest, v.Prefix):
		case v.ASN == 0:
			if !stays[v] {
				filters = append(filters, slurm.Filter{Prefix: &v.Prefix, ASN: &v.ASN, Comment: comment})
			}
		case asn != nil && v.ASN != *asn:
			r.Newer = append(r.Newer, v)
		}
	}
	slices.SortFunc(r.Newer, compareVRP)
	slices.SortFunc(filters, func(a, b slurm.Filter) int { return rov.ComparePrefix(*a.Prefix, *b.Prefix) })
	filters = slices.CompactFunc(filters, func(a, b slurm.Filter) bool { return *a.Prefix == *b.Prefix })
	// A filter also takes the VRPs for AS 0 inside its prefix that are to stay.
	if len(filters) > 0 {
		t := rov.New(now)
		for _, f := range filters {
			for _, near := range []func(func(int) bool){t.Covering(*f.Prefix), t.Within(*f.Prefix)} {
				for i := range near {
					if v := bare(now[i]); (was[v] || stays[v]) && f.Matches(v) {
						back[v] = true
					}
				}
			}
		}
	}

	var assertions []slurm.Assertion
	all := make([]state.VRP, 0, len(back))
	for v := range back {
		all = append(all, v)
	}
	slices.SortFunc(all, compareVRP)
	for _, v := range all {
		switch {
		case asn == nil || v.ASN == *asn:
			r.Own = append(r.Own, v)
		case v.ASN == 0:
			r.Zero = append(r.Zero, v)
		default:
			r.Others = append(r.Others, v)
		}
		n := v.MaxLen
		assertions = append(assertions, slurm.Assertion{ASN: v.ASN, Prefix: v.Prefix, MaxLen: &n, Comment: comment})
	}
	r.File = slurm.New(filters, assertions)
	return r
}

func compareVRP(a, b state.VRP) int {
	return cmp.Or(rov.ComparePrefix(a.Prefix, b.Prefix), cmp.Compare(a.MaxLen, b.MaxLen), cmp.Compare(a.ASN, b.ASN))
}

func touches(list []netip.Prefix, p netip.Prefix) bool {
	return slices.ContainsFunc(list, p.Overlaps)
}
