// Copyright Lu Heng (卢恒), heng.lu
// SPDX-License-Identifier: Apache-2.0

package continuity

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"runningcode/internal/rov"
	"runningcode/internal/slurm"
	"runningcode/internal/state"
	"runningcode/internal/statelog"
)

func asn(n uint32) *uint32 { return &n }

// world is a small registry: holder A has 10.0.0.0/16 and 10.2.0.0/16, holder B
// 10.1.0.0/16. Another registry knows 10.3.0.0/16.
func world(t *testing.T, vrps ...string) *state.State {
	t.Helper()
	reg := map[string][]string{
		"ripencc": {
			"ripencc|ipv4|10.0.0.0|65536|NL|20100101|allocated|A",
			"ripencc|ipv4|10.1.0.0|65536|NL|20100101|allocated|B",
			"ripencc|ipv4|10.2.0.0|65536|NL|20100101|assigned|A",
			"ripencc|ipv4|10.4.0.0|65536||20100101|available|",
		},
		"arin": {"arin|ipv4|10.3.0.0|65536|US|20100101|allocated|C"},
	}
	s := &state.State{Date: "2026-12-21", VRPsAt: time.Unix(1e9, 0), Expires: map[string][]int64{}}
	for _, r := range state.Registries {
		c := &state.Component{Registry: r, Class: "reg", Lines: reg[r]}
		v := &state.Component{Registry: r, Class: "vrp"}
		type line struct {
			text string
			at   int64
		}
		var lines []line
		for _, l := range vrps { // "registry|prefix|max|asn hours"
			text, hours, _ := strings.Cut(l, " ")
			if strings.HasPrefix(text, r+"|") {
				h := int64(24)
				fmt.Sscan(hours, &h)
				lines = append(lines, line{text, 1e9 + h*3600})
			}
		}
		slices.SortFunc(lines, func(a, b line) int { return strings.Compare(a.text, b.text) })
		for _, l := range lines {
			v.Lines = append(v.Lines, l.text)
			s.Expires[r] = append(s.Expires[r], l.at)
		}
		s.Components = append(s.Components, c, v)
	}
	return s
}

func play(t *testing.T, s *state.State, sc Scenario, routes string) *Result {
	t.Helper()
	list, err := ParseRoutes([]byte(routes), 0)
	if err != nil {
		t.Fatal(err)
	}
	r, err := Simulate(s, sc, list, "")
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func own(r *Result) string {
	var out []string
	for _, x := range r.Routes {
		out = append(out, fmt.Sprintf("%s %s>%s>%s", x.Prefix, x.Before, x.After, x.Loaded))
	}
	return strings.Join(out, "\n")
}

func TestModes(t *testing.T) {
	s := world(t,
		"ripencc|10.0.0.0/16|24|1",
		"ripencc|10.2.0.0/16|16|2",
		"ripencc|10.1.0.0/16|16|3",
		"arin|10.3.0.0/16|16|1",
	)
	// AS 1 announces one prefix with a ROA, one without, and one from elsewhere.
	routes := "1 10.0.7.0/24\n1 10.4.0.0/16\n1 10.3.0.0/16\n2 10.2.0.0/16\n3 10.1.0.0/16\n"
	for _, c := range []struct{ mode, want string }{
		// A lapsed trust anchor makes routes NotFound, not Invalid.
		{Expire, "10.0.7.0/24 Valid>NotFound>Valid\n10.3.0.0/16 Valid>Valid>Valid\n10.4.0.0/16 NotFound>NotFound>NotFound"},
		{Revoke, "10.0.7.0/24 Valid>NotFound>Valid\n10.3.0.0/16 Valid>Valid>Valid\n10.4.0.0/16 NotFound>NotFound>NotFound"},
		// ROAs for AS 0 make them Invalid.
		{AS0, "10.0.7.0/24 Valid>Invalid>Valid\n10.3.0.0/16 Valid>Valid>Valid\n10.4.0.0/16 NotFound>NotFound>NotFound"},
	} {
		r := play(t, s, Scenario{Registry: "ripencc", Mode: c.mode, ASN: asn(1)}, routes)
		if got := own(r); got != c.want {
			t.Errorf("%s:\n%s\nwant\n%s", c.mode, got, c.want)
		}
		if r.Harmed != 0 {
			t.Errorf("%s: the file harms %d routes", c.mode, r.Harmed)
		}
		// The event at holder A also takes AS 2's route; holder B is not touched.
		var others int
		for _, n := range r.Others {
			others += n
		}
		if want := map[string]int{Expire: 2, Revoke: 1, AS0: 1}[c.mode]; others != want {
			t.Errorf("%s: %d other routes change, want %d", c.mode, others, want)
		}
	}
	// AS 0 ROAs alone do nothing to a route that has a ROA (RFC 6483 section 4).
	r := play(t, s, Scenario{Registry: "ripencc", Mode: AS0, ASN: asn(1)}, routes)
	if r.ZeroOnly[Path{rov.Valid, rov.Valid, rov.Valid}] != 2 {
		t.Errorf("AS 0 alone: %v", r.ZeroOnly)
	}
	for _, bad := range []Scenario{
		{Registry: "nowhere", Mode: Expire}, {Registry: "arin", Mode: "x"}, {Registry: "afrinic", Mode: Revoke, ASN: asn(1)},
	} {
		if _, err := Simulate(s, bad, nil, ""); err == nil {
			t.Errorf("%+v was played", bad)
		}
	}
}

// A ROA that covers the route from outside the event makes it Invalid instead.
func TestInvalidWhereAnotherROACovers(t *testing.T) {
	s := world(t, "ripencc|10.0.0.0/16|24|1", "arin|10.0.0.0/8|8|9")
	for _, mode := range []string{Expire, Revoke} {
		r := play(t, s, Scenario{Registry: "ripencc", Mode: mode, ASN: asn(1)}, "1 10.0.0.0/24")
		if got := own(r); got != "10.0.0.0/24 Valid>Invalid>Valid" {
			t.Errorf("%s: %s", mode, got)
		}
	}
}

// Bringing back 10.0.0.0/16 for AS 1 alone would turn AS 2's route inside it from
// NotFound to Invalid. AS 3's ROA cannot cover any of AS 1's space: it stays out.
func TestOthersComeBackToo(t *testing.T) {
	s := world(t, "ripencc|10.0.0.0/16|16|1", "ripencc|10.0.5.0/24|24|2", "ripencc|10.1.0.0/16|16|3")
	r := play(t, s, Scenario{Registry: "ripencc", Mode: Expire, ASN: asn(1)}, "1 10.0.0.0/16\n2 10.0.5.0/24\n3 10.1.0.0/16")
	if len(r.Recovery.Own) != 1 || len(r.Recovery.Others) != 1 || r.Recovery.Others[0].ASN != 2 {
		t.Errorf("own %v, others %v", r.Recovery.Own, r.Recovery.Others)
	}
	if r.Harmed != 0 || r.Others[Path{rov.Valid, rov.NotFound, rov.Valid}] != 1 || r.Others[Path{rov.Valid, rov.NotFound, rov.NotFound}] != 1 {
		t.Errorf("harmed %d, others %v", r.Harmed, r.Others)
	}
}

func TestCourse(t *testing.T) {
	// AS 1's own ROA lapses after 10 hours, the one that covers it after 30: in
	// between its route is Invalid. AS 2 has no such cover. AS 3 has a second ROA
	// at another registry and never changes.
	s := world(t, "ripencc|10.0.1.0/24|24|1 10", "ripencc|10.0.0.0/16|16|2 30", "ripencc|10.1.0.0/16|16|3 5", "arin|10.1.0.0/16|16|3 5")
	r := play(t, s, Scenario{Registry: "ripencc", Mode: Expire}, "1 10.0.1.0/24\n2 10.0.0.0/16\n3 10.1.0.0/16")
	l := r.Wide
	if l.First != 10*time.Hour || l.Last != 30*time.Hour || l.Passing != 1 || l.Longest != 20*time.Hour {
		t.Errorf("%+v", l)
	}
	want := map[int]string{0: "2 0 0", 6: "2 0 0", 12: "1 1 0", 24: "1 1 0", 36: "0 0 2"}
	for _, h := range l.Hours {
		if w, ok := want[int(h.After.Hours())]; ok && fmt.Sprint(h.Valid, h.Invalid, h.NotFound) != w {
			t.Errorf("after %v: %d %d %d, want %s", h.After, h.Valid, h.Invalid, h.NotFound, w)
		}
	}
	// The same instant, looked at through the whole simulation.
	r = play(t, s, Scenario{Registry: "ripencc", Mode: Expire, ASN: asn(1), After: 12 * time.Hour}, "1 10.0.1.0/24")
	if got := own(r); got != "10.0.1.0/24 Valid>Invalid>Valid" {
		t.Error(got)
	}
}

// Whatever is lost and whatever comes instead, for every network and every route
// it can announce: the file gives its routes their earlier state back, and leaves
// no other route worse off. The space is small enough to try every route.
func TestRecoverEverywhere(t *testing.T) {
	rnd := rand.New(rand.NewPCG(5, 6))
	pick := func() state.VRP {
		p, _ := netip.AddrFrom4([4]byte{10, 0, byte(rnd.IntN(64)), 0}).Prefix(18 + rnd.IntN(7))
		return state.VRP{TA: "ripencc", Prefix: p, MaxLen: p.Bits() + rnd.IntN(25-p.Bits()), ASN: uint32(rnd.IntN(5))}
	}
	var routes []rov.Route
	for bits := 18; bits <= 24; bits++ {
		for i := 0; i < 64; i += 1 << (24 - bits) {
			for as := uint32(1); as < 5; as++ {
				routes = append(routes, rov.Route{Prefix: netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 0, byte(i), 0}), bits), Origin: as})
			}
		}
	}
	for round := range 400 {
		var before, now []state.VRP
		for range rnd.IntN(14) {
			v := pick()
			before = append(before, v)
			if rnd.IntN(3) == 0 {
				now = append(now, v)
			}
		}
		var newer []state.VRP // ROAs of routable networks that came after the last intact state
		for range rnd.IntN(4) {
			v := pick()
			if rnd.IntN(2) == 0 {
				v.ASN = 0
			}
			now = append(now, v)
			if v.ASN != 0 {
				newer = append(newer, v)
			}
		}
		for as := uint32(1); as < 5; as++ {
			interest, everything := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/18")}, rnd.IntN(2) == 0
			if !everything {
				interest = Interest(before, nil, &as)
			}
			r := Recover(before, now, "", &as, interest, "")
			text, err := r.File.Text()
			if err != nil {
				t.Fatal(err)
			}
			f, err := slurm.Parse(text)
			if err != nil {
				t.Fatal(err)
			}
			was, is, loaded := rov.New(before), rov.New(now), rov.New(f.Apply(now))
			for _, x := range routes {
				b, a, l := was.Validate(x, nil), is.Validate(x, nil), loaded.Validate(x, nil)
				if x.Origin == as && b == rov.Valid && l != rov.Valid {
					t.Fatalf("round %d AS%d: %v was Valid, is %s with the file\nbefore %v\nnow %v\n%s", round, as, x.Prefix, l, before, now, text)
				}
				if x.Origin == as && len(newer) == 0 && everything && rank[l] < rank[b] {
					t.Fatalf("round %d AS%d: %v was %s, is %s with the file\nbefore %v\nnow %v\n%s", round, as, x.Prefix, b, l, before, now, text)
				}
				if rank[l] < rank[a] && l != b {
					t.Fatalf("round %d AS%d: the file turns %v from %s to %s (before %s)\nbefore %v\nnow %v\n%s", round, as, x, a, l, b, before, now, text)
				}
			}
		}
		// For everyone at once the file gives back exactly the earlier VRPs, and
		// leaves the newer ROAs of routable networks in place.
		f := Recover(before, now, "", nil, nil, "").File
		if a, b := set(f.Apply(now), ""), set(slices.Concat(before, newer), ""); fmt.Sprint(a) != fmt.Sprint(b) {
			t.Fatalf("round %d: recovering everything gives %v, want %v", round, a, b)
		}
	}
}

// A holder closes 10.0.0.0/16 with a ROA for AS 0 and opens two /24s, one of them
// for its customer. When all of it is lost, all of it comes back for AS 1: else a
// hijack of the closed part, Invalid until then, would be let in.
func TestOwnZeroComesBack(t *testing.T) {
	s := world(t, "ripencc|10.0.0.0/16|16|0", "ripencc|10.0.4.0/24|24|1", "ripencc|10.0.5.0/24|24|2")
	r := play(t, s, Scenario{Registry: "ripencc", Mode: Expire, ASN: asn(1)}, "1 10.0.4.0/24\n2 10.0.5.0/24\n666 10.0.9.0/24\n666 10.0.4.0/24")
	if len(r.Recovery.Own) != 1 || len(r.Recovery.Zero) != 1 || len(r.Recovery.Others) != 1 || r.Harmed != 0 {
		t.Errorf("own %v, AS 0 %v, others %v, harmed %d", r.Recovery.Own, r.Recovery.Zero, r.Recovery.Others, r.Harmed)
	}
	if r.Others[Path{rov.Invalid, rov.NotFound, rov.Invalid}] != 2 || r.Others[Path{rov.Valid, rov.NotFound, rov.Valid}] != 1 {
		t.Errorf("others %v", r.Others)
	}
	// Of the two hijacks one is for a prefix that has a Valid route.
	if r.Rivals != 1 {
		t.Errorf("%d rivals", r.Rivals)
	}
}

// Undoing one registry's part leaves every other registry's as it is now, for
// hundreds of random states: what comes out is that registry's old VRPs and the
// others' new ones.
func TestOneRegistryAlone(t *testing.T) {
	rnd := rand.New(rand.NewPCG(7, 8))
	some := func(n int) (out []state.VRP) {
		for range rnd.IntN(n) {
			p, _ := netip.AddrFrom4([4]byte{10, 0, byte(rnd.IntN(4)) << 6, 0}).Prefix(16 + rnd.IntN(3))
			out = append(out, state.VRP{TA: []string{"arin", "ripencc"}[rnd.IntN(2)], Prefix: p, MaxLen: p.Bits(), ASN: uint32(rnd.IntN(3))})
		}
		return out
	}
	for round := range 2000 {
		before, now := some(9), some(9)
		want := set(before, "ripencc")
		was := set(before, "")
		for _, v := range now {
			if v.TA == "arin" || v.ASN != 0 || was[bare(v)] {
				want[bare(v)] = true
			}
		}
		f := Recover(before, now, "ripencc", nil, nil, "").File
		if got := set(f.Apply(now), ""); fmt.Sprint(got) != fmt.Sprint(want) {
			t.Fatalf("round %d\nbefore %v\nnow %v\ngot  %v\nwant %v", round, before, now, got, want)
		}
	}
}

func TestProof(t *testing.T) {
	s := world(t, "ripencc|10.0.0.0/16|16|1", "ripencc|10.0.5.0/24|24|2", "ripencc|10.1.0.0/16|16|3", "arin|10.3.0.0/16|24|1", "apnic|10.8.0.0/16|16|1", "afrinic|10.9.0.0/16|16|7", "lacnic|10.7.0.0/16|16|7")
	r := play(t, s, Scenario{Registry: "ripencc", Mode: Expire, ASN: asn(1)}, "1 10.0.0.0/16")
	p, err := Prove(s, r.Recovery.File)
	if err != nil {
		t.Fatal(err)
	}
	text, err := p.Text()
	if err != nil {
		t.Fatal(err)
	}
	e, err := statelog.New(s, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckProof(r.Recovery.File, text, e); err != nil {
		t.Fatal(err)
	}
	// Someone adds an assertion of their own.
	forged := slurm.New(nil, append(slices.Clone(r.Recovery.File.Assertions.Prefix), slurm.Assertion{ASN: 666, Prefix: netip.MustParsePrefix("10.0.0.0/16")}))
	if err := CheckProof(forged, text, e); err == nil {
		t.Error("an assertion without a proof was accepted")
	}
	// Someone also writes a proof for it.
	var q Proof
	json.Unmarshal(text, &q)
	x := q.VRPs[0]
	x.Line = "ripencc|10.0.0.0/16|16|666"
	q.VRPs = append(q.VRPs, x)
	bad, _ := q.Text()
	if err := CheckProof(forged, bad, e); err == nil {
		t.Error("a made-up proof was accepted")
	}
	// Another day's entry.
	other := world(t, "ripencc|10.0.0.0/16|16|1")
	o, _ := statelog.New(other, nil, nil, nil)
	if err := CheckProof(r.Recovery.File, text, o); err == nil {
		t.Error("a proof for another root was accepted")
	}
}

func TestParseRoutes(t *testing.T) {
	got, err := ParseRoutes([]byte("% RIS\n# x\n\n174\t0.0.0.0/0\t4\nAS64500 192.0.2.0/24\n192.0.2.0/24,as64501\n{64500,64501}\t10.0.0.0/8\t300\n64500\t192.0.2.0/24\t9\n64502\t2001:DB8::/32\t400\n"), 9)
	if err != nil {
		t.Fatal(err)
	}
	if s := fmt.Sprint(got); s != "[{192.0.2.0/24 64500} {192.0.2.0/24 64501} {2001:db8::/32 64502}]" {
		t.Error(s)
	}
	for _, bad := range []string{"x", "64500 192.0.2.0", "AS 192.0.2.0/24"} {
		if _, err := ParseRoutes([]byte(bad), 0); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
