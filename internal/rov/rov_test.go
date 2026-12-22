// Copyright Lu Heng (卢恒), heng.lu
// SPDX-License-Identifier: Apache-2.0

package rov

import (
	"math/rand/v2"
	"net/netip"
	"testing"

	"runningcode/internal/state"
)

func vrp(prefix string, max int, asn uint32) state.VRP {
	return state.VRP{Prefix: netip.MustParsePrefix(prefix), MaxLen: max, ASN: asn}
}

func TestRFC6811(t *testing.T) {
	table := New([]state.VRP{
		vrp("192.0.2.0/24", 24, 64500),
		vrp("198.51.100.0/22", 24, 64501),
		vrp("203.0.113.0/24", 24, 0),
		vrp("2001:db8::/32", 48, 64502),
		vrp("2001:db8:1::/48", 48, 0),
		vrp("2001:db8:1::/48", 48, 64503),
	})
	for _, c := range []struct {
		prefix string
		origin uint32
		want   Status
	}{
		{"192.0.2.0/24", 64500, Valid},
		{"192.0.2.0/24", 64501, Invalid},   // another origin
		{"192.0.2.0/25", 64500, Invalid},   // longer than the maximum length
		{"192.0.0.0/16", 64500, NotFound},  // a VRP inside the route does not cover it
		{"198.51.101.0/24", 64501, Valid},  // inside the maximum length
		{"203.0.113.0/24", 64500, Invalid}, // only AS 0
		{"203.0.113.0/24", 0, Invalid},     // AS 0 matches nothing, not even AS 0
		{"2001:db8:5::/48", 64502, Valid},
		{"2001:db8:1::/48", 64503, Valid}, // a ROA for a routable AS prevails over AS 0
		{"2001:db8:1::/48", 64502, Valid},
		{"2001:db9::/32", 64502, NotFound},
		{"10.0.0.0/8", 64500, NotFound},
	} {
		if got := table.Validate(Route{netip.MustParsePrefix(c.prefix), c.origin}, nil); got != c.want {
			t.Errorf("%s AS%d = %s, want %s", c.prefix, c.origin, got, c.want)
		}
	}
}

// naive is RFC 6811 section 2 written as directly as possible.
func naive(vrps []state.VRP, r Route, gone []bool) Status {
	covered := false
	for i, v := range vrps {
		if gone != nil && gone[i] || !v.Prefix.Contains(r.Prefix.Addr()) || v.Prefix.Bits() > r.Prefix.Bits() {
			continue
		}
		covered = true
		if v.ASN != 0 && v.ASN == r.Origin && r.Prefix.Bits() <= v.MaxLen {
			return Valid
		}
	}
	if covered {
		return Invalid
	}
	return NotFound
}

func TestAgainstNaive(t *testing.T) {
	rnd := rand.New(rand.NewPCG(1, 2))
	prefix := func() netip.Prefix {
		p, _ := netip.AddrFrom4([4]byte{10, byte(rnd.IntN(4) << 6), byte(rnd.IntN(256)), 0}).Prefix(8 + rnd.IntN(17))
		return p
	}
	for range 200 {
		var vrps []state.VRP
		var gone []bool
		for range rnd.IntN(40) {
			p := prefix()
			vrps = append(vrps, state.VRP{Prefix: p, MaxLen: p.Bits() + rnd.IntN(25-p.Bits()), ASN: uint32(rnd.IntN(4))})
			gone = append(gone, rnd.IntN(3) == 0)
		}
		table := New(vrps)
		for range 100 {
			r := Route{prefix(), uint32(rnd.IntN(4))}
			if got, want := table.Validate(r, gone), naive(vrps, r, gone); got != want {
				t.Fatalf("%v over %v (gone %v) = %s, want %s", r, vrps, gone, got, want)
			}
			in := map[int]bool{}
			for i := range table.Within(r.Prefix) {
				in[i] = true
			}
			for i, v := range vrps {
				if want := r.Prefix.Contains(v.Prefix.Addr()) && v.Prefix.Bits() > r.Prefix.Bits(); in[i] != want {
					t.Fatalf("Within(%v) has %v: %v", r.Prefix, v.Prefix, in[i])
				}
			}
		}
	}
}
