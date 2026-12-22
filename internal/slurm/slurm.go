// Copyright Lu Heng (卢恒), heng.lu
// SPDX-License-Identifier: Apache-2.0

// Package slurm reads, writes and applies the local override files of RFC 8416.
package slurm

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"

	"runningcode/internal/state"
)

// Filter removes the validated VRPs it matches (RFC 8416 section 3.3.1).
type Filter struct {
	Prefix  *netip.Prefix `json:"prefix,omitempty"`
	ASN     *uint32       `json:"asn,omitempty"`
	Comment string        `json:"comment,omitempty"`
}

// Assertion adds a VRP (RFC 8416 section 3.4.1). No filter ever removes it.
type Assertion struct {
	ASN     uint32       `json:"asn"`
	Prefix  netip.Prefix `json:"prefix"`
	MaxLen  *int         `json:"maxPrefixLength,omitempty"`
	Comment string       `json:"comment,omitempty"`
}

// VRP is the assertion as a VRP, without a trust anchor.
func (a Assertion) VRP() state.VRP {
	v := state.VRP{Prefix: a.Prefix, MaxLen: a.Prefix.Bits(), ASN: a.ASN}
	if a.MaxLen != nil {
		v.MaxLen = *a.MaxLen
	}
	return v
}

// File is a SLURM file. The BGPsec members are required by the RFC and stay empty.
type File struct {
	Version int `json:"slurmVersion"`
	Filters struct {
		Prefix []Filter          `json:"prefixFilters"`
		BGPsec []json.RawMessage `json:"bgpsecFilters"`
	} `json:"validationOutputFilters"`
	Assertions struct {
		Prefix []Assertion       `json:"prefixAssertions"`
		BGPsec []json.RawMessage `json:"bgpsecAssertions"`
	} `json:"locallyAddedAssertions"`
}

// New makes a file of the given filters and assertions.
func New(filters []Filter, assertions []Assertion) *File {
	f := &File{Version: 1}
	f.Filters.Prefix, f.Filters.BGPsec = append([]Filter{}, filters...), []json.RawMessage{}
	f.Assertions.Prefix, f.Assertions.BGPsec = append([]Assertion{}, assertions...), []json.RawMessage{}
	return f
}

// Text is the file as it goes to a validator.
func (f *File) Text() ([]byte, error) {
	b, err := json.MarshalIndent(f, "", "  ")
	return append(b, '\n'), err
}

// Parse reads a file. Like the RFC, it takes any deviation as an error.
func Parse(data []byte) (*File, error) {
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	f := &File{}
	if err := d.Decode(f); err != nil {
		return nil, fmt.Errorf("not a SLURM file: %w", err)
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, errors.New("not a SLURM file: data after the end")
	}
	if f.Version != 1 {
		return nil, fmt.Errorf("SLURM version %d is not 1", f.Version)
	}
	for _, x := range f.Filters.Prefix {
		if x.Prefix == nil && x.ASN == nil {
			return nil, errors.New("a prefix filter names neither a prefix nor an AS number")
		}
		if x.Prefix != nil && *x.Prefix != x.Prefix.Masked() {
			return nil, fmt.Errorf("filter prefix %v has host bits set", x.Prefix)
		}
	}
	for _, x := range f.Assertions.Prefix {
		if v := x.VRP(); v.Prefix != v.Prefix.Masked() || v.MaxLen < v.Prefix.Bits() || v.MaxLen > v.Prefix.Addr().BitLen() {
			return nil, fmt.Errorf("impossible assertion %v maxPrefixLength %d", v.Prefix, v.MaxLen)
		}
	}
	return f, nil
}

// Matches reports whether the filter removes v: every member it has must match, and
// its prefix matches VRPs equal to it or inside it.
func (x Filter) Matches(v state.VRP) bool {
	if x.ASN != nil && *x.ASN != v.ASN {
		return false
	}
	return x.Prefix == nil || x.Prefix.Bits() <= v.Prefix.Bits() && x.Prefix.Contains(v.Prefix.Addr())
}

// Apply gives the VRPs a relying party holds once it has loaded the file: the
// filters first, then the assertions.
func (f *File) Apply(vrps []state.VRP) []state.VRP {
	var wide []Filter                 // the filters that name no prefix
	by := map[netip.Prefix][]Filter{} // the others: a registry-wide file has tens of thousands
	var used [129]bool                // the prefix lengths among those
	for _, x := range f.Filters.Prefix {
		if x.Prefix == nil {
			wide = append(wide, x)
			continue
		}
		by[*x.Prefix] = append(by[*x.Prefix], x)
		used[x.Prefix.Bits()] = true
	}
	filtered := func(v state.VRP) bool {
		matches := func(x Filter) bool { return x.Matches(v) }
		if slices.ContainsFunc(wide, matches) {
			return true
		}
		for bits, in := range used[:v.Prefix.Bits()+1] {
			if in {
				q, _ := v.Prefix.Addr().Prefix(bits)
				if slices.ContainsFunc(by[q], matches) {
					return true
				}
			}
		}
		return false
	}
	out := make([]state.VRP, 0, len(vrps)+len(f.Assertions.Prefix))
	for _, v := range vrps {
		if !filtered(v) {
			out = append(out, v)
		}
	}
	for _, a := range f.Assertions.Prefix {
		out = append(out, a.VRP())
	}
	return out
}
