// Copyright Lu Heng (卢恒), heng.lu
// SPDX-License-Identifier: Apache-2.0

// Package continuity answers two questions about routes when a registry's
// certificates fail, are taken back or are turned against a holder: what happens
// to each route, and which local file puts back the last state that was intact.
package continuity

import (
	"fmt"
	"net/netip"
	"slices"
	"time"

	"runningcode/internal/rov"
	"runningcode/internal/state"
)

// Modes of failure.
const (
	Expire = "expire" // nothing under the trust anchor is renewed any more
	Revoke = "revoke" // the resource certificates of the holder are revoked
	AS0    = "as0"    // they are revoked, and ROAs for AS 0 cover the addresses
)

// Scenario is one event at one registry.
type Scenario struct {
	Registry string
	Mode     string
	ASN      *uint32       // the network it is told for; nil for everyone
	After    time.Duration // expire: this long after the VRPs were validated; 0 for the end
}

// Event is what a scenario does to the VRPs that relying parties hold.
type Event struct {
	After   []state.VRP    // what is left, with any ROAs for AS 0 at the end
	Zero    []state.VRP    // the VRPs for AS 0 that came
	Blocks  []netip.Prefix // the address blocks acted on; nil means the whole registry
	Holders int            // how many holders they belong to
}

// Play works out the event. The routes show whose addresses the network uses.
func Play(s *state.State, vrps []state.VRP, sc Scenario, routes []rov.Route) (*Event, error) {
	if !slices.Contains(state.Registries, sc.Registry) {
		return nil, fmt.Errorf("unknown registry %q: use one of %v", sc.Registry, state.Registries)
	}
	keep := func(gone func(i int, v state.VRP) bool) (out []state.VRP) {
		for i, v := range vrps {
			if v.TA != sc.Registry || !gone(i, v) {
				out = append(out, v)
			}
		}
		return out
	}
	if sc.Mode == Expire {
		if sc.After == 0 {
			return &Event{After: keep(func(int, state.VRP) bool { return true })}, nil
		}
		expires, err := Expiries(s, vrps, sc.Registry)
		if err != nil {
			return nil, err
		}
		at := s.VRPsAt.Add(sc.After).Unix()
		return &Event{After: keep(func(i int, _ state.VRP) bool { return expires[i] <= at })}, nil
	}
	if sc.Mode != Revoke && sc.Mode != AS0 {
		return nil, fmt.Errorf("unknown mode %q: use expire, revoke or as0", sc.Mode)
	}
	held, err := state.NewHoldings(s.Component(sc.Registry, "reg").Lines)
	if err != nil {
		return nil, err
	}
	ev := &Event{}
	var hit func(state.Reg) bool
	if sc.ASN == nil {
		hit = func(state.Reg) bool { return true }
	} else {
		// The holders of the addresses the network announces or, where none of its
		// routes is known, of those the ROAs authorise it for.
		holders := map[string]bool{}
		note := func(p netip.Prefix) {
			for _, r := range held.Overlapping(p) {
				if r.Delegated() {
					holders[r.Party()] = true
				}
			}
		}
		for _, r := range routes {
			if r.Origin == *sc.ASN {
				note(r.Prefix)
			}
		}
		if len(holders) == 0 {
			for _, v := range vrps {
				if v.TA == sc.Registry && v.ASN == *sc.ASN {
					note(v.Prefix)
				}
			}
		}
		if len(holders) == 0 {
			return nil, fmt.Errorf("AS%d uses no addresses registered at %s in this state", *sc.ASN, sc.Registry)
		}
		ev.Holders = len(holders)
		hit = func(r state.Reg) bool { return holders[r.Party()] }
	}
	for _, r := range held.Addresses(hit) {
		ev.Blocks = append(ev.Blocks, r.Prefixes()...)
	}
	// A certificate holds only its holder's addresses, so a VRP goes with it when
	// every registration it touches belongs to the holders acted on.
	ev.After = keep(func(_ int, v state.VRP) bool {
		if sc.ASN == nil {
			return true
		}
		touched := held.Overlapping(v.Prefix)
		return len(touched) > 0 && !slices.ContainsFunc(touched, func(r state.Reg) bool { return !hit(r) })
	})
	if sc.Mode == AS0 {
		for _, b := range ev.Blocks {
			ev.Zero = append(ev.Zero, state.VRP{TA: sc.Registry, Prefix: b, MaxLen: b.Addr().BitLen()})
		}
		ev.After = append(ev.After, ev.Zero...)
	}
	if sc.ASN == nil {
		ev.Blocks = nil
	}
	return ev, nil
}

// Expiries gives the time each VRP lapses if nothing under the registry's trust
// anchor is signed again. VRPs of other trust anchors get no limit.
func Expiries(s *state.State, vrps []state.VRP, registry string) ([]int64, error) {
	times := s.Expires[registry]
	if len(times) == 0 {
		return nil, fmt.Errorf("the state has no expiry times for %s: they come from rpki-client", registry)
	}
	out := make([]int64, len(vrps))
	n := 0
	for i, v := range vrps {
		out[i] = 1<<63 - 1
		if v.TA == registry {
			out[i] = times[n]
			n++
		}
	}
	return out, nil
}

// Lapse is the course of an expiry: how many routes are in which state when.
type Lapse struct {
	Hours   []Hour
	First   time.Duration // until the first route loses its last matching VRP
	Last    time.Duration // until the last one does
	Passing int           // routes that are Invalid on the way, because a VRP that covers them outlives theirs
	Longest time.Duration // the longest any of them stays Invalid
}

// Hour is the state of the routes some time after the last renewal.
type Hour struct {
	After                    time.Duration
	Valid, Invalid, NotFound int
}

// Course follows the routes that a registry's VRPs make Valid while those VRPs lapse.
func Course(s *state.State, t *rov.Table, registry string, routes []rov.Route) (*Lapse, error) {
	expires, err := Expiries(s, t.VRPs, registry)
	if err != nil {
		return nil, err
	}
	type end struct{ match, cover int64 } // when the last matching and the last other covering VRP lapse
	var ends []end
	start := s.VRPsAt.Unix()
	since := func(at int64) time.Duration { return time.Duration(at-start) * time.Second }
	l := &Lapse{First: 1<<63 - 1}
	for _, r := range routes {
		var e end
		theirs := false
		for i := range t.Covering(r.Prefix) {
			v := t.VRPs[i]
			if v.ASN == r.Origin && v.ASN != 0 && r.Prefix.Bits() <= v.MaxLen {
				e.match = max(e.match, expires[i])
				theirs = theirs || v.TA == registry
			} else {
				e.cover = max(e.cover, expires[i])
			}
		}
		if !theirs || e.match == 1<<63-1 {
			continue // never Valid through this registry, or Valid through another as well
		}
		ends = append(ends, e)
		l.First, l.Last = min(l.First, since(e.match)), max(l.Last, since(e.match))
		if e.cover > e.match {
			l.Passing++
			if e.cover < 1<<63-1 {
				l.Longest = max(l.Longest, since(e.cover)-since(e.match))
			}
		}
	}
	if len(ends) == 0 {
		return nil, nil
	}
	for _, h := range []int{0, 6, 12, 18, 24, 36, 48, 72, 96, 120, 144, 168} {
		at := start + int64(h)*3600
		p := Hour{After: time.Duration(h) * time.Hour}
		for _, e := range ends {
			switch {
			case e.match > at:
				p.Valid++
			case e.cover > at:
				p.Invalid++
			default:
				p.NotFound++
			}
		}
		l.Hours = append(l.Hours, p)
	}
	return l, nil
}
