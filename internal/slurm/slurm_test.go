// Copyright Lu Heng (卢恒), heng.lu
// SPDX-License-Identifier: Apache-2.0

package slurm

import (
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"runningcode/internal/state"
)

func vrp(prefix string, max int, asn uint32) state.VRP {
	return state.VRP{Prefix: netip.MustParsePrefix(prefix), MaxLen: max, ASN: asn}
}

// The example of RFC 8416 section 3.5, without its BGPsec entries.
const example = `{
  "slurmVersion": 1,
  "validationOutputFilters": {
    "prefixFilters": [
      {"prefix": "192.0.2.0/24", "comment": "All VRPs encompassed by prefix"},
      {"asn": 64496, "comment": "All VRPs matching ASN"},
      {"prefix": "198.51.100.0/24", "asn": 64497, "comment": "All VRPs encompassed by prefix, matching ASN"}
    ],
    "bgpsecFilters": []
  },
  "locallyAddedAssertions": {
    "prefixAssertions": [
      {"asn": 64496, "prefix": "198.51.100.0/24", "comment": "My other important route"},
      {"asn": 64496, "prefix": "2001:DB8::/32", "maxPrefixLength": 48, "comment": "My other important de-aggregated routes"}
    ],
    "bgpsecAssertions": []
  }
}`

func TestApply(t *testing.T) {
	f, err := Parse([]byte(example))
	if err != nil {
		t.Fatal(err)
	}
	got := f.Apply([]state.VRP{
		vrp("192.0.2.0/24", 24, 1),       // equal to the filter prefix: goes
		vrp("192.0.2.128/25", 25, 2),     // inside it: goes
		vrp("192.0.0.0/16", 24, 3),       // contains it: stays
		vrp("203.0.113.0/24", 24, 64496), // goes by AS number
		vrp("198.51.100.0/24", 24, 64497),
		vrp("198.51.100.0/24", 24, 64498), // another AS: stays
	})
	want := []state.VRP{
		vrp("192.0.0.0/16", 24, 3),
		vrp("198.51.100.0/24", 24, 64498),
		vrp("198.51.100.0/24", 24, 64496), // asserted, although a filter names its AS
		vrp("2001:db8::/32", 48, 64496),
	}
	if !slices.Equal(got, want) {
		t.Errorf("got %v\nwant %v", got, want)
	}
}

// Apply looks filters up by prefix. It has to give what the definition gives:
// a VRP goes if any filter matches it.
func TestApplyAsDefined(t *testing.T) {
	random := func() netip.Prefix {
		if rand.IntN(2) == 0 {
			p, _ := netip.AddrFrom4([4]byte{10, byte(rand.IntN(4)) << 6}).Prefix(8 + rand.IntN(5))
			return p
		}
		p, _ := netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, byte(rand.IntN(4)) << 6}).Prefix(32 + rand.IntN(5))
		return p
	}
	for range 500 {
		var filters []Filter
		for range rand.IntN(6) {
			var x Filter
			kind := rand.IntN(3)
			if kind != 0 {
				p := random()
				x.Prefix = &p
			}
			if kind != 1 {
				n := uint32(rand.IntN(3))
				x.ASN = &n
			}
			filters = append(filters, x)
		}
		var vrps, want []state.VRP
		for range 40 {
			p := random()
			v := state.VRP{Prefix: p, MaxLen: p.Bits(), ASN: uint32(rand.IntN(3))}
			vrps = append(vrps, v)
			if !slices.ContainsFunc(filters, func(x Filter) bool { return x.Matches(v) }) {
				want = append(want, v)
			}
		}
		if got := New(filters, nil).Apply(vrps); !slices.Equal(got, want) {
			t.Fatalf("filters %v\nVRPs %v\ngot  %v\nwant %v", filters, vrps, got, want)
		}
	}
}

func TestStrict(t *testing.T) {
	for name, edit := range map[string][2]string{
		"unknown member":        {`"slurmVersion": 1,`, `"slurmVersion": 1, "author": "x",`},
		"another version":       {`"slurmVersion": 1,`, `"slurmVersion": 2,`},
		"empty filter":          {`"asn": 64496, "comment": "All VRPs matching ASN"`, `"comment": "nothing"`},
		"impossible max length": {`"maxPrefixLength": 48`, `"maxPrefixLength": 31`},
		"host bits":             {`"prefix": "2001:DB8::/32"`, `"prefix": "2001:DB8::1/32"`},
	} {
		s := strings.Replace(example, edit[0], edit[1], 1)
		if s == example {
			t.Fatalf("%s: the edit changes nothing", name)
		}
		if _, err := Parse([]byte(s)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := Parse([]byte(example + "{}")); err == nil {
		t.Error("trailing data: accepted")
	}
}

func TestRoundTrip(t *testing.T) {
	f := New(nil, nil)
	b, err := f.Text()
	if err != nil {
		t.Fatal(err)
	}
	// RFC 8416 requires all four lists to be present, also when they are empty.
	for _, m := range []string{"prefixFilters", "bgpsecFilters", "prefixAssertions", "bgpsecAssertions"} {
		if !strings.Contains(string(b), `"`+m+`": []`) {
			t.Errorf("%s is missing or not an empty list:\n%s", m, b)
		}
	}
	if _, err := Parse(b); err != nil {
		t.Error(err)
	}
}
