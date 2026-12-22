// Copyright Lu Heng (卢恒), heng.lu
// SPDX-License-Identifier: Apache-2.0

package state

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// Reg is one line of a registry's delegated-extended file in canonical form.
type Reg struct {
	Registry string
	Type     string // asn, ipv4 or ipv6
	Start    string // first number, in canonical text
	Value    string // how many numbers (asn, ipv4) or the prefix length (ipv6)
	CC       string
	Date     string
	Status   string
	Holder   string // the byte-wise smallest resource of the same holder, or ""
}

// Delegated reports whether the registry lists the resource as held by someone.
func (r Reg) Delegated() bool { return r.Status == "allocated" || r.Status == "assigned" }

// Party identifies who holds the resource, within one state: the holder label, or
// the record itself where the registry names no holder.
func (r Reg) Party() string {
	if r.Holder != "" {
		return r.Holder
	}
	return r.resource()
}

func (r Reg) resource() string { return r.Type + "/" + r.Start + "/" + r.Value }

// Line is the canonical text of the record: eight fields joined by "|".
func (r Reg) Line() string {
	return strings.Join([]string{r.Registry, r.Type, r.Start, r.Value, r.CC, r.Date, r.Status, r.Holder}, "|")
}

// ParseReg reads a canonical line back.
func ParseReg(line string) (Reg, error) {
	f := strings.Split(line, "|")
	if len(f) != 8 {
		return Reg{}, fmt.Errorf("registration line has %d fields: %q", len(f), line)
	}
	return Reg{f[0], f[1], f[2], f[3], f[4], f[5], f[6], f[7]}, nil
}

// span returns the first and last number of the record.
func (r Reg) span() (lo, hi num, err error) {
	switch r.Type {
	case "asn":
		s, e1 := strconv.ParseUint(r.Start, 10, 32)
		n, e2 := strconv.ParseUint(r.Value, 10, 33)
		if e1 != nil || e2 != nil || n == 0 || s+n > 1<<32 {
			return lo, hi, fmt.Errorf("bad AS number range %s+%s", r.Start, r.Value)
		}
		return num{0, s}, num{0, s + n - 1}, nil
	case "ipv4":
		a, e1 := netip.ParseAddr(r.Start)
		n, e2 := strconv.ParseUint(r.Value, 10, 33)
		if e1 != nil || e2 != nil || !a.Is4() || n == 0 {
			return lo, hi, fmt.Errorf("bad IPv4 range %s+%s", r.Start, r.Value)
		}
		s := numOf(a)
		if s.lo+n > 1<<32 {
			return lo, hi, fmt.Errorf("bad IPv4 range %s+%s", r.Start, r.Value)
		}
		return s, num{0, s.lo + n - 1}, nil
	case "ipv6":
		a, e1 := netip.ParseAddr(r.Start)
		n, e2 := strconv.Atoi(r.Value)
		if e1 != nil || e2 != nil || !a.Is6() || n < 0 || n > 128 {
			return lo, hi, fmt.Errorf("bad IPv6 prefix %s/%s", r.Start, r.Value)
		}
		p := netip.PrefixFrom(a, n)
		if p.Masked().Addr() != a {
			return lo, hi, fmt.Errorf("IPv6 prefix %s/%s has host bits set", r.Start, r.Value)
		}
		s := numOf(a)
		return s, s.lastOf(n), nil
	}
	return lo, hi, fmt.Errorf("unknown resource type %q", r.Type)
}

// ParseRegistryFile turns one delegated-extended file into canonical lines,
// sorted and unique. The file is taken only if it is intact: every line parses,
// it names the registry expected, and its own record and summary counts agree
// with what it holds.
func ParseRegistryFile(registry string, data []byte) ([]string, error) {
	type rec struct {
		Reg
		group string
	}
	var (
		recs    []rec
		header  []string
		summary = map[string]int{}
		counted = map[string]int{}
		label   = map[string]string{} // file-local holder id -> smallest resource
	)
	for n, line := range strings.Split(string(data), "\n") {
		line = strings.TrimRight(line, "\r \t")
		if line == "" || line[0] == '#' {
			continue
		}
		f := strings.Split(line, "|")
		if header == nil {
			if len(f) < 7 || !strings.HasPrefix(f[0], "2") || f[1] != registry {
				return nil, fmt.Errorf("line %d is not the header of a %s file: %q", n+1, registry, line)
			}
			header = f
			continue
		}
		if len(f) == 6 && f[5] == "summary" {
			c, err := strconv.Atoi(f[4])
			if err != nil {
				return nil, fmt.Errorf("line %d: bad summary count: %q", n+1, line)
			}
			summary[f[2]] = c
			continue
		}
		if len(f) < 7 {
			return nil, fmt.Errorf("line %d has %d fields: %q", n+1, len(f), line)
		}
		r := rec{Reg: Reg{Registry: f[0], Type: f[2], Start: f[3], Value: f[4], CC: strings.ToUpper(f[1]), Date: f[5], Status: f[6]}}
		if len(f) > 7 {
			r.group = f[7]
		}
		if err := r.canonicalise(registry); err != nil {
			return nil, fmt.Errorf("line %d: %v: %q", n+1, err, line)
		}
		counted[r.Type]++
		if r.group != "" {
			if l, seen := label[r.group]; !seen || r.resource() < l {
				label[r.group] = r.resource()
			}
		}
		recs = append(recs, r)
	}
	if header == nil {
		return nil, fmt.Errorf("no header line: this is not a %s file", registry)
	}
	if want, err := strconv.Atoi(header[3]); err != nil || want != len(recs) {
		return nil, fmt.Errorf("the header announces %s records, the file holds %d", header[3], len(recs))
	}
	for t, c := range counted {
		if summary[t] != c {
			return nil, fmt.Errorf("the summary announces %d %s records, the file holds %d", summary[t], t, c)
		}
	}
	lines := make([]string, len(recs))
	for i, r := range recs {
		r.Holder = label[r.group] // "" for a record without a holder
		lines[i] = r.Line()
	}
	slices.Sort(lines)
	return slices.Compact(lines), nil
}

// canonicalise checks a record and rewrites its number in canonical text.
func (r *Reg) canonicalise(registry string) error {
	if r.Registry != registry {
		return fmt.Errorf("record of %q in a %s file", r.Registry, registry)
	}
	switch r.Type {
	case "asn":
		n, err := strconv.ParseUint(r.Start, 10, 32)
		if err != nil {
			return err
		}
		r.Start = strconv.FormatUint(n, 10)
	case "ipv4", "ipv6":
		a, err := netip.ParseAddr(r.Start)
		if err != nil {
			return err
		}
		r.Start = a.String()
	}
	v, err := strconv.ParseUint(r.Value, 10, 33)
	if err != nil {
		return err
	}
	r.Value = strconv.FormatUint(v, 10)
	if _, _, err := r.span(); err != nil {
		return err
	}
	switch r.Status {
	case "allocated", "assigned", "available", "reserved":
	default:
		return fmt.Errorf("unknown status %q", r.Status)
	}
	if len(r.Date) != 0 && (len(r.Date) != 8 || strings.Trim(r.Date, "0123456789") != "") {
		return fmt.Errorf("bad date %q", r.Date)
	}
	if len(r.CC) != 0 && len(r.CC) != 2 {
		return fmt.Errorf("bad country code %q", r.CC)
	}
	return nil
}
