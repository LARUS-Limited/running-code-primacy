// Copyright Lu Heng (卢恒), heng.lu
// SPDX-License-Identifier: Apache-2.0

package continuity

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"

	"runningcode/internal/rov"
	"runningcode/internal/state"
)

var events = map[string]string{
	Expire: "nothing under the trust anchor is renewed any more, and it lapses",
	Revoke: "the resource certificates of the holders are revoked",
	AS0:    "the resource certificates are revoked, and ROAs for AS 0 cover the addresses",
}

var names = map[string]string{"afrinic": "AFRINIC", "apnic": "APNIC", "arin": "ARIN", "lacnic": "LACNIC", "ripencc": "RIPE NCC"}

// Report writes the result for people.
func (res *Result) Report(s *state.State, routeSource string, routes int) string {
	var b strings.Builder
	p := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	p("%s, %s: %s", names[res.Registry], res.Mode, events[res.Mode])
	p("state   %s  %s", s.Date, s.Root())
	if !s.VRPsAt.IsZero() {
		p("VRPs    validated %s", s.VRPsAt.UTC().Format("2006-01-02 15:04:05 UTC"))
	}
	p("routes  %d, %s", routes, routeSource)
	if res.After > 0 {
		p("time    %v after the VRPs were validated", res.After)
	}
	if res.Mode != Expire && res.ASN != nil {
		p("scope   all addresses of the %d holder(s) whose addresses AS%d uses: %d prefixes", res.Event.Holders, *res.ASN, len(res.Event.Blocks))
	}
	if res.ASN != nil {
		p("\nAS%d", *res.ASN)
		paths(p, res.Own)
		if res.Mode == AS0 {
			p("\n  if its ROAs stayed in place and only the AS 0 ROAs came:")
			for _, k := range order(res.ZeroOnly) {
				p("  %-9s -> %-9s %9d", k.Before, k.After, res.ZeroOnly[k])
			}
		}
		if c := res.Course; c != nil {
			course(p, c, "its routes")
		}
	}
	title := "\nother networks: %d with routes that change"
	if res.ASN == nil {
		title = "\nnetworks with routes that change: %d"
	}
	p(title, res.Origins)
	if len(res.Others) > 0 {
		paths(p, res.Others)
	}
	if res.Rivals > 0 {
		p("  routes that go from Invalid to NotFound and compete with one that was Valid: %d", res.Rivals)
	}
	if res.Wide != nil {
		course(p, res.Wide, "every route that is Valid through this registry alone")
	}
	r := res.Recovery
	p("\nSLURM file (RFC 8416): %d assertions, %d filters", len(r.File.Assertions.Prefix), len(r.File.Filters.Prefix))
	if res.ASN != nil {
		p("  %d for AS%d", len(r.Own), *res.ASN)
		if len(r.Zero) > 0 {
			p("  %d for AS 0 over the same addresses, as before", len(r.Zero))
		}
		if len(r.Others) > 0 {
			p("  %d for other networks inside the same prefixes: without them the file would turn their routes Invalid", len(r.Others))
		}
	}
	p("  routes it leaves worse off than the event did: %d", res.Harmed)
	p("\nNotFound routes are still accepted, but nothing marks a hijack of them any more.")
	p("Invalid routes are dropped by every network that rejects Invalid.")
	return b.String()
}

func order(m map[Path]int) []Path {
	keys := make([]Path, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b Path) int {
		return cmp.Or(cmp.Compare(m[b], m[a]), strings.Compare(fmt.Sprint(a), fmt.Sprint(b)))
	})
	return keys
}

func paths(p func(string, ...any), m map[Path]int) {
	p("  %-9s    %-9s    %-10s  %9s", "before", "after", "with SLURM", "routes")
	for _, k := range order(m) {
		p("  %-9s -> %-9s -> %-10s  %9d", k.Before, k.After, k.Loaded, m[k])
	}
}

func course(p func(string, ...any), l *Lapse, what string) {
	p("\n  hours after the validation, %s", what)
	p("  %5s %9s %9s %9s", "hours", rov.Valid, rov.Invalid, rov.NotFound)
	done := false
	for _, h := range l.Hours {
		if done {
			break // everything has lapsed, further lines would repeat
		}
		p("  %5.0f %9d %9d %9d", h.After.Hours(), h.Valid, h.Invalid, h.NotFound)
		done = h.Valid == 0 && h.Invalid == 0
	}
	p("  the first route loses its ROA after %s, the last after %s", hm(l.First), hm(l.Last))
	if l.Passing > 0 {
		p("  %d of them turn Invalid on the way, because a VRP that covers them outlives their own (for up to %s)", l.Passing, hm(l.Longest))
	}
}

func hm(d time.Duration) string {
	return fmt.Sprintf("%d h %02d min", int(d.Hours()), int(d.Minutes())%60)
}

// CSV writes the routes with their three states.
func (res *Result) CSV() []byte {
	var b strings.Builder
	b.WriteString("prefix,origin,before,after,with_slurm\n")
	for _, r := range res.Routes {
		fmt.Fprintf(&b, "%s,AS%d,%s,%s,%s\n", r.Prefix, r.Origin, r.Before, r.After, r.Loaded)
	}
	return []byte(b.String())
}
