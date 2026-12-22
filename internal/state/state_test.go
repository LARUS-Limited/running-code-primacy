// Copyright Lu Heng (卢恒), heng.lu
// SPDX-License-Identifier: Apache-2.0

package state

import (
	"encoding/base64"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const file = `#comment
2.3|afrinic|20261221|7|19700101|20261221|00000
afrinic|*|asn|*|2|summary
afrinic|*|ipv4|*|3|summary
afrinic|*|ipv6|*|2|summary
afrinic|ZA|asn|64500|1|20100101|allocated|AAAA
afrinic|ZA|asn|64501|3|20100101|allocated|BBBB
afrinic|za|ipv4|192.0.2.0|256|20100101|assigned|AAAA
afrinic|ZA|ipv4|198.51.100.0|768|20110101|allocated|BBBB
afrinic||ipv4|203.0.113.0|256||available|
afrinic|ZA|ipv6|2001:0DB8:0000::|32|20120101|allocated|AAAA
afrinic|ZA|ipv6|2001:db8:8000::|33|20120101|reserved
`

func parse(t *testing.T, text string) []string {
	t.Helper()
	lines, err := ParseRegistryFile("afrinic", []byte(text))
	if err != nil {
		t.Fatal(err)
	}
	return lines
}

func TestRegistryFile(t *testing.T) {
	want := []string{
		"afrinic|asn|64500|1|ZA|20100101|allocated|asn/64500/1",
		"afrinic|asn|64501|3|ZA|20100101|allocated|asn/64501/3",
		"afrinic|ipv4|192.0.2.0|256|ZA|20100101|assigned|asn/64500/1",
		"afrinic|ipv4|198.51.100.0|768|ZA|20110101|allocated|asn/64501/3",
		"afrinic|ipv4|203.0.113.0|256|||available|",
		"afrinic|ipv6|2001:db8:8000::|33|ZA|20120101|reserved|",
		"afrinic|ipv6|2001:db8::|32|ZA|20120101|allocated|asn/64500/1",
	}
	got := parse(t, file)
	if !slices.Equal(got, want) {
		t.Fatalf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	// The registry may write the same facts differently: other holder ids, another
	// order, CRLF line ends. The state must not move.
	other := strings.NewReplacer("AAAA", "9f3c", "BBBB", "0001", "\n", "\r\n").Replace(file)
	if !slices.Equal(parse(t, other), want) {
		t.Error("new holder ids or line ends change the state")
	}
	l := strings.Split(strings.TrimSpace(file), "\n")
	slices.Reverse(l[5:])
	if !slices.Equal(parse(t, strings.Join(l, "\n")), want) {
		t.Error("the order of the file changes the state")
	}
}

func TestBrokenRegistryFile(t *testing.T) {
	for name, edit := range map[string][2]string{
		"cut short":         {"afrinic|ZA|ipv6|2001:db8:8000::|33|20120101|reserved\n", ""},
		"another registry":  {"2.3|afrinic", "2.3|apnic"},
		"foreign record":    {"afrinic|ZA|asn|64500", "arin|ZA|asn|64500"},
		"wrong summary":     {"asn|*|2|", "asn|*|3|"},
		"bad address":       {"192.0.2.0", "192.0.2.300"},
		"host bits":         {"2001:db8:8000::|33", "2001:db8:8001::|33"},
		"past the end":      {"203.0.113.0|256", "255.255.255.0|512"},
		"unknown status":    {"|assigned|", "|legacy|"},
		"an error page":     {file, "<html>503</html>"},
		"an empty download": {file, ""},
	} {
		s := strings.Replace(file, edit[0], edit[1], 1)
		if s == file {
			t.Fatalf("%s: the edit changes nothing", name)
		}
		if _, err := ParseRegistryFile("afrinic", []byte(s)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The test vector of draft-ietf-sidrops-rpki-ccr-11, appendix B.
func TestCCRDigest(t *testing.T) {
	v := func(p string, max int, asn uint32) VRP { return VRP{"x", netip.MustParsePrefix(p), max, asn} }
	got, err := CCRDigest([]VRP{
		v("3fff::/32", 32, 65551), v("2001:db8::/48", 48, 65536), v("192.0.2.0/24", 24, 0),
		v("3fff::/32", 32, 65550), v("198.51.100.0/24", 28, 65536), v("2001:db8::/48", 48, 65536),
	})
	if err != nil {
		t.Fatal(err)
	}
	if s := base64.StdEncoding.EncodeToString(got[:]); s != "D7GXkab9xejDm5KqaoYNDnApeP+5BX/9ExEBesfHTHo=" {
		t.Errorf("digest %s", s)
	}
}

func TestValidated(t *testing.T) {
	rpkiclient := `{"metadata":{"buildtime":"2026-12-21T05:31:26Z"},"roas":[
	 {"asn":64500,"prefix":"192.0.2.0/24","maxLength":24,"ta":"ripe","expires":200},
	 {"asn":64500,"prefix":"192.0.2.0/24","maxLength":24,"ta":"ripe","expires":300},
	 {"asn":64501,"prefix":"2001:db8::/32","maxLength":48,"ta":"arin","expires":100}],"bgpsec_keys":[{}]}`
	v, err := ParseValidated([]byte(rpkiclient))
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprint(v.Lines, v.Expires); got != "map[arin:[arin|2001:db8::/32|48|64501] ripencc:[ripencc|192.0.2.0/24|24|64500]] map[arin:[100] ripencc:[300]]" {
		t.Error(got)
	}
	routinator := `{"metadata":{"generated":1797831086,"generatedTime":"2026-12-21T05:31:26Z"},"roas":[
	 {"asn":"AS64501","prefix":"2001:db8::/32","maxLength":48,"ta":"arin"},
	 {"asn":"AS64500","prefix":"192.0.2.0/24","maxLength":24,"ta":"ripe"}]}`
	w, err := ParseValidated([]byte(routinator))
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(w.Lines, w.At) != fmt.Sprint(v.Lines, v.At) || w.Expires != nil {
		t.Errorf("the two validators give different states: %v %v", w, v)
	}
	// The test vector of the CCR draft again, now as rpki-client's output.
	vector := `{"metadata":{"buildtime":"2026-12-21T05:31:26Z","ccr_vrps_hash":"D7GXkab9xejDm5KqaoYNDnApeP+5BX/9ExEBesfHTHo="},"roas":[
	 {"asn":0,"prefix":"192.0.2.0/24","maxLength":24,"ta":"ripe","expires":1},{"asn":65536,"prefix":"198.51.100.0/24","maxLength":28,"ta":"ripe","expires":1},
	 {"asn":65536,"prefix":"2001:db8::/48","maxLength":48,"ta":"ripe","expires":1},{"asn":65550,"prefix":"3fff::/32","maxLength":32,"ta":"ripe","expires":1},
	 {"asn":65551,"prefix":"3fff::/32","maxLength":32,"ta":"another","expires":1}]}`
	if v, err := ParseValidated([]byte(vector)); err != nil || v.Skipped["another"] != 1 {
		t.Errorf("rpki-client's own digest: %v", err)
	}
	for _, bad := range []string{"", "[]", "{}", `{"roas":[`, `{"roas":[]}`, strings.Replace(rpkiclient, `"maxLength":48`, `"maxLength":31`, 1),
		strings.Replace(vector, "65550", "65552", 1)} {
		if _, err := ParseValidated([]byte(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

// random makes a state over a small number space, so that changes collide.
func random(rnd *rand.Rand) *State {
	s := &State{Date: "2026-12-21"}
	for i, r := range Registries {
		var reg, vrp []string
		for at := 0; at < 256; {
			n := 1 << rnd.IntN(5)
			if at+n > 256 {
				break
			}
			if at%n == 0 && rnd.IntN(4) > 0 {
				status := []string{"allocated", "assigned", "available", "reserved"}[rnd.IntN(4)]
				reg = append(reg, Reg{r, "ipv4", fmt.Sprintf("10.%d.%d.0", i*rnd.IntN(2), at), fmt.Sprint(n * 256), "ZZ", "20200101", status, ""}.Line())
			}
			at += n
		}
		for range rnd.IntN(20) {
			p, _ := netip.AddrFrom4([4]byte{10, byte(i), byte(rnd.IntN(256)), 0}).Prefix(16 + rnd.IntN(9))
			vrp = append(vrp, VRP{r, p, p.Bits() + rnd.IntN(25-p.Bits()), uint32(rnd.IntN(3))}.Line())
		}
		for class, lines := range map[string][]string{"reg": reg, "vrp": vrp} {
			slices.Sort(lines)
			s.Components = append(s.Components, &Component{Registry: r, Class: class, Lines: slices.Compact(lines), AsOf: s.Date})
		}
	}
	slices.SortFunc(s.Components, func(a, b *Component) int { return strings.Compare(a.Registry+a.Class, b.Registry+b.Class) })
	return s
}

// The CSV of rpki-client, of Routinator and of the RIPE NCC's daily archive.
func TestCSV(t *testing.T) {
	for _, c := range []struct{ text, want string }{
		{"ASN,IP Prefix,Max Length,Trust Anchor,Expires\nAS64500,10.0.0.0/8,16,ripe,1797830000\nAS0,2001:db8::/32,128,arin,1797830000\n",
			"[{ripencc 10.0.0.0/8 16 64500} {arin 2001:db8::/32 128 0}]"},
		{"ASN,IP Prefix,Max Length,Trust Anchor\r\nAS64500,10.0.0.0/8,8,ripe\r\n", "[{ripencc 10.0.0.0/8 8 64500}]"},
		{"URI,ASN,IP Prefix,Max Length,Not Before,Not After\nrsync://x/y.roa,AS8283,91.208.34.0/24,24,2020-04-02 10:59:42,2021-07-01 00:00:00\nrsync://x/z.roa,AS1,10.0.0.0/8,,2020-04-02 10:59:42,2021-07-01 00:00:00\n",
			"[{ 91.208.34.0/24 24 8283} { 10.0.0.0/8 8 1}]"},
	} {
		got, err := ParseVRPs([]byte(c.text))
		if err != nil || fmt.Sprint(got) != c.want {
			t.Errorf("%q: %v %v, want %s", c.text, got, err, c.want)
		}
	}
	for _, bad := range []string{"", "x", "ASN,Prefix\n1,10.0.0.0/8\n", "ASN,IP Prefix,Max Length\nAS1,10.0.0.0/8,7\n", "ASN,IP Prefix,Max Length\nAS1,10.0.0.0/8\n", "ASN,IP Prefix,Max Length\nASx,10.0.0.0/8,8\n"} {
		if _, err := ParseVRPs([]byte(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestDiffs(t *testing.T) {
	rnd := rand.New(rand.NewPCG(3, 4))
	for range 200 {
		a, b := random(rnd), random(rnd)
		d := ParseDiff(Compare(a, b).Text())
		forward, err := a.Apply(d)
		if err != nil || forward.Root() != b.Root() {
			t.Fatalf("applying the differences does not give the later state: %v", err)
		}
		back, err := b.Apply(d.Reverse())
		if err != nil || back.Root() != a.Root() {
			t.Fatalf("undoing the differences does not give the earlier state: %v", err)
		}
		if len(d) > 0 {
			if _, err := b.Apply(d); err == nil {
				t.Fatal("the differences were applied twice")
			}
		}
	}
}

func TestChanges(t *testing.T) {
	st := func(reg map[string][]string, vrp []string) *State {
		s := &State{Date: "2026-12-21"}
		for _, r := range Registries {
			c := &Component{Registry: r, Class: "reg", Lines: reg[r]}
			slices.Sort(c.Lines)
			v := &Component{Registry: r, Class: "vrp"}
			for _, l := range vrp {
				if strings.HasPrefix(l, r+"|") {
					v.Lines = append(v.Lines, l)
				}
			}
			slices.Sort(v.Lines)
			s.Components = append(s.Components, c, v)
		}
		return s
	}
	a := st(map[string][]string{
		"arin": {
			"arin|ipv4|10.0.0.0|1024|US|20100101|allocated|h",  // will be split: no change
			"arin|ipv4|10.1.0.0|65536|US|20100101|allocated|h", // will move to ripencc
			"arin|ipv4|10.2.0.0|512|US|20100101|allocated|h",   // half of it will be withdrawn
			"arin|ipv4|10.3.0.0|256|US|20100101|allocated|h",   // new country code
			"arin|ipv4|10.4.0.0|256||||",
			"arin|asn|64500|1|US|20100101|assigned|h", // new holder label
		},
		"apnic": {"apnic|ipv4|10.9.0.0|256||20100101|available|"},
	}, []string{"arin|10.0.0.0/22|22|64500", "arin|10.2.0.0/23|24|64500", "arin|10.3.0.0/24|24|0"})
	b := st(map[string][]string{
		"arin": {
			"arin|ipv4|10.0.0.0|512|US|20100101|allocated|h",
			"arin|ipv4|10.0.2.0|512|US|20100101|allocated|h",
			"arin|ipv4|10.2.0.0|256|US|20100101|allocated|h",
			"arin|ipv4|10.2.1.0|256||20261221|reserved|",
			"arin|ipv4|10.3.0.0|256|CA|20100101|allocated|h",
			"arin|asn|64500|1|US|20100101|assigned|k",
			"arin|ipv4|10.5.0.0|768|US|20261221|allocated|k",
		},
		"ripencc": {"ripencc|ipv4|10.1.0.0|65536|NL|20100101|allocated|x"},
		"apnic":   {"apnic|ipv4|10.9.0.0|256||20261221|reserved|"},
	}, []string{"arin|10.0.0.0/22|24|64500", "arin|10.3.0.0/24|24|0", "arin|10.5.0.0/24|24|64500"})
	a.Component("arin", "reg").Lines = slices.DeleteFunc(a.Component("arin", "reg").Lines, func(l string) bool { return strings.HasSuffix(l, "||||") })
	list, err := Changes(a, b, Compare(a, b))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, c := range list {
		got = append(got, strings.Join([]string{c.Kind, c.Registry, c.Class, c.What, c.Detail}, " "))
	}
	want := []string{
		"pool apnic reg 10.9.0.0/24 available  20100101 -> reserved  20261221",
		"relabelled arin reg AS64500 h -> k",
		"moved-out arin reg 10.1.0.0/16 now at ripencc",
		"withdrawn arin reg 10.2.1.0/24 allocated US 20100101",
		"changed arin reg 10.3.0.0/24 allocated US 20100101 -> allocated CA 20100101",
		"added arin reg 10.5.0.0/23 allocated US 20261221",
		"added arin reg 10.5.2.0/24 allocated US 20261221",
		"changed arin vrp 10.0.0.0/22 AS64500 maxLength 22 -> 24",
		"withdrawn arin vrp 10.2.0.0/23 AS64500 maxLength 24",
		"added arin vrp 10.5.0.0/24 AS64500 maxLength 24",
		"moved-in ripencc reg 10.1.0.0/16 from arin",
	}
	if !slices.Equal(got, want) {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestStoreAndCarryOver(t *testing.T) {
	dir, out := t.TempDir(), t.TempDir()
	put := func(name, text string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	roas := ""
	for i, r := range Registries {
		for _, day := range []string{"20261220", "20261221"} {
			if r == "lacnic" && day == "20261221" {
				put(RegistryFileName(r, day), "<html>503</html>")
				continue
			}
			put(RegistryFileName(r, day), strings.ReplaceAll(file, "afrinic", r))
		}
		roas += fmt.Sprintf(`{"asn":%d,"prefix":"10.%d.0.0/16","maxLength":16,"ta":%q,"expires":%d},`, i+1, i, r, 100+i)
	}
	put(VRPFileName, `{"metadata":{"buildtime":"2026-12-20T05:00:00Z"},"roas":[`+strings.TrimSuffix(roas, ",")+`]}`)
	first, inputs, faults, err := Build("2026-12-20", dir, nil)
	if err != nil || len(faults) > 0 || len(inputs) != 6 {
		t.Fatal(err, faults, inputs)
	}
	if err := first.Write(out); err != nil {
		t.Fatal(err)
	}
	stored, err := Read(out)
	if err != nil || stored.Root() != first.Root() || fmt.Sprint(stored.Expires) != fmt.Sprint(first.Expires) || !stored.VRPsAt.Equal(first.VRPsAt) {
		t.Fatalf("a stored state reads back differently: %v", err)
	}

	// The next day one registry serves an error page and the validator loses a trust
	// anchor: both components stay as they were last intact, and say so.
	put(VRPFileName, `{"metadata":{"buildtime":"2026-12-21T05:00:00Z"},"roas":[`+strings.TrimSuffix(strings.Replace(roas, `"ta":"ripencc"`, `"ta":"other"`, 1), ",")+`]}`)
	if _, _, _, err := Build("2026-12-21", dir, nil); err == nil {
		t.Error("a state with holes was built from nothing")
	}
	second, _, faults, err := Build("2026-12-21", dir, stored)
	if err != nil || len(faults) != 2 {
		t.Fatal(err, faults)
	}
	for _, c := range second.Components {
		want := "2026-12-21"
		if c.Registry == "lacnic" && c.Class == "reg" || c.Registry == "ripencc" && c.Class == "vrp" {
			want = "2026-12-20"
		}
		if c.AsOf != want {
			t.Errorf("%s %s is as of %s, want %s", c.Registry, c.Class, c.AsOf, want)
		}
	}
	if second.Root() != first.Root() {
		t.Error("the root moved although nothing changed")
	}
}
