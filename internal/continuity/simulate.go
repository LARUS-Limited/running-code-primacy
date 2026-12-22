// Copyright Lu Heng (卢恒), heng.lu
// SPDX-License-Identifier: Apache-2.0

package continuity

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"runningcode/internal/rov"
	"runningcode/internal/state"
)

// Path is a route's state before the event, after it, and once the file is loaded.
type Path struct{ Before, After, Loaded rov.Status }

// Result is a scenario played through.
type Result struct {
	Scenario
	Event    *Event
	Recovery *Recovery
	Routes   []RoutePath  // of the network, or (for everyone) those the event changes
	Own      map[Path]int // routes of the network asked for
	Others   map[Path]int // routes of other networks that the event changes
	Origins  int          // how many other networks those belong to
	Harmed   int          // routes the file leaves worse off than the event did
	Rivals   int          // routes that were Invalid, are NotFound now, and compete with one that was Valid
	ZeroOnly map[Path]int // as0: the network's routes if its ROAs stayed in place
	Course   *Lapse       // expire: the network's routes over time
	Wide     *Lapse       // expire: all routes of the registry over time
}

// RoutePath is a route with its three states.
type RoutePath struct {
	rov.Route
	Path
}

// Simulate plays a scenario over a set of routes.
func Simulate(s *state.State, sc Scenario, routes []rov.Route, comment string) (*Result, error) {
	before, err := s.VRPs()
	if err != nil {
		return nil, err
	}
	ev, err := Play(s, before, sc, routes)
	if err != nil {
		return nil, err
	}
	interest := Interest(before, routes, sc.ASN)
	res := &Result{Scenario: sc, Event: ev, Recovery: Recover(before, ev.After, sc.Registry, sc.ASN, interest, comment)}
	res.judge(before, ev.After, routes)
	table := rov.New(before)
	mine := routes
	if sc.ASN != nil {
		mine = slices.DeleteFunc(slices.Clone(routes), func(r rov.Route) bool { return r.Origin != *sc.ASN })
	}
	if sc.Mode == Expire && s.Expires[sc.Registry] != nil {
		if res.Wide, err = Course(s, table, sc.Registry, routes); err != nil {
			return nil, err
		}
		if sc.ASN != nil {
			if res.Course, err = Course(s, table, sc.Registry, mine); err != nil {
				return nil, err
			}
		}
	}
	if sc.Mode == AS0 {
		res.ZeroOnly = map[Path]int{}
		with := rov.New(slices.Concat(before, ev.Zero))
		for _, r := range mine {
			b := table.Validate(r, nil)
			a := with.Validate(r, nil)
			res.ZeroOnly[Path{b, a, a}]++
		}
	}
	return res, nil
}

// Interest lists the prefixes a network is authorised for or announces.
func Interest(vrps []state.VRP, routes []rov.Route, asn *uint32) []netip.Prefix {
	var out []netip.Prefix
	if asn == nil {
		return nil
	}
	for _, v := range vrps {
		if v.ASN == *asn {
			out = append(out, v.Prefix)
		}
	}
	for _, r := range routes {
		if r.Origin == *asn {
			out = append(out, r.Prefix)
		}
	}
	return out
}

var rank = map[rov.Status]int{rov.Invalid: 0, rov.NotFound: 1, rov.Valid: 2}

// judge validates every route against the three sets of VRPs.
func (res *Result) judge(before, after []state.VRP, routes []rov.Route) {
	tables := []*rov.Table{rov.New(before), rov.New(after), rov.New(res.Recovery.File.Apply(after))}
	res.Own, res.Others = map[Path]int{}, map[Path]int{}
	origins := map[uint32]bool{}
	valid := map[netip.Prefix][]uint32{} // the origins of the routes that were Valid
	var freed []rov.Route                // those that were Invalid and are NotFound
	defer func() {
		for _, r := range freed {
			if rivals(valid, r) {
				res.Rivals++
			}
		}
	}()
	for _, r := range routes {
		p := Path{tables[0].Validate(r, nil), tables[1].Validate(r, nil), tables[2].Validate(r, nil)}
		// A route the file takes back to its earlier state is not worse off, even if
		// that state was Invalid: a hijack has to be Invalid again.
		if rank[p.Loaded] < rank[p.After] && p.Loaded != p.Before {
			res.Harmed++
		}
		if p.Before == rov.Valid {
			valid[r.Prefix] = append(valid[r.Prefix], r.Origin)
		} else if p.Before == rov.Invalid && p.After == rov.NotFound {
			freed = append(freed, r)
		}
		own := res.ASN != nil && r.Origin == *res.ASN
		switch {
		case own:
			res.Own[p]++
		case p.Before != p.After || p.After != p.Loaded:
			res.Others[p]++
			origins[r.Origin] = true
		}
		if own || res.ASN == nil && p.Before != p.After {
			res.Routes = append(res.Routes, RoutePath{r, p})
		}
	}
	res.Origins = len(origins)
}

// rivals tells whether another AS had a Valid route for the same prefix or for
// one around it: a router that accepts r can prefer it, and takes a more specific
// one always.
func rivals(valid map[netip.Prefix][]uint32, r rov.Route) bool {
	for bits := r.Prefix.Bits(); bits > 0; bits-- {
		for _, origin := range valid[netip.PrefixFrom(r.Prefix.Addr(), bits).Masked()] {
			if origin != r.Origin {
				return true
			}
		}
	}
	return false
}

// RoutesOf makes a route of every ROA: its own prefix, announced by its AS.
func RoutesOf(vrps []state.VRP) []rov.Route {
	out := make([]rov.Route, 0, len(vrps))
	for _, v := range vrps {
		if v.ASN != 0 {
			out = append(out, rov.Route{Prefix: v.Prefix, Origin: v.ASN})
		}
	}
	slices.SortFunc(out, rov.Compare)
	return slices.Compact(out)
}

// ParseRoutes reads routes, one per line, as "origin prefix" or "prefix origin"
// with spaces, tabs or commas between. It takes the RIS whois dumps
// (https://www.ris.ripe.net/dumps/) as they are; their third column is how many
// peers see the route, and those seen by fewer than minPeers are left out. Lines
// that start with % or # are comments. Routes with an AS_SET as origin are left
// out: they never match a VRP.
func ParseRoutes(data []byte, minPeers int) ([]rov.Route, error) {
	var out []rov.Route
	sc := bufio.NewScanner(bytes.NewReader(data))
	for n := 1; sc.Scan(); n++ {
		l := strings.TrimSpace(sc.Text())
		if l == "" || l[0] == '%' || l[0] == '#' {
			continue
		}
		f := strings.FieldsFunc(l, func(r rune) bool { return r == ' ' || r == '\t' || r == ',' })
		if len(f) < 2 {
			return nil, fmt.Errorf("line %d: not a route: %q", n, l)
		}
		if strings.Contains(f[0], "/") {
			f[0], f[1] = f[1], f[0]
		}
		if strings.HasPrefix(f[0], "{") {
			continue
		}
		if len(f) > 2 && minPeers > 0 {
			if n, err := strconv.Atoi(f[2]); err == nil && n < minPeers {
				continue
			}
		}
		p, err := netip.ParsePrefix(f[1])
		asn, err2 := strconv.ParseUint(strings.TrimPrefix(strings.ToUpper(f[0]), "AS"), 10, 32)
		if err := errors.Join(err, err2); err != nil {
			return nil, fmt.Errorf("line %d: not a route: %q", n, l)
		}
		out = append(out, rov.Route{Prefix: p.Masked(), Origin: uint32(asn)})
	}
	slices.SortFunc(out, rov.Compare)
	return slices.Compact(out), sc.Err()
}
