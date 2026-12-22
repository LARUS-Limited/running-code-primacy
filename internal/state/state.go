// Copyright Lu Heng (卢恒), heng.lu
// SPDX-License-Identifier: Apache-2.0

// Package state holds one day's number-resource state in canonical form.
//
// A state has ten components: for each of the five registries, the registrations
// it publishes ("reg") and the validated ROA payloads under its trust anchor
// ("vrp"). A component is a set of text lines in byte order. docs/FORMAT.md is
// the full specification.
package state

import (
	"bufio"
	"bytes"
	"compress/bzip2"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"runningcode/internal/merkle"
)

// Registries in the order the format uses.
var Registries = []string{"afrinic", "apnic", "arin", "lacnic", "ripencc"}

// Classes in the order the format uses.
var Classes = []string{"reg", "vrp"}

// Component is one registry's registrations or VRPs.
type Component struct {
	Registry string
	Class    string
	Lines    []string // sorted, unique
	AsOf     string   // the day this component was last seen intact, YYYY-MM-DD
	tree     *merkle.Tree
}

// Tree is the Merkle tree over the component's lines.
func (c *Component) Tree() *merkle.Tree {
	if c.tree == nil {
		c.tree = merkle.New(c.Lines)
	}
	return c.tree
}

// Leaf is the component's own line in the state tree.
func (c *Component) Leaf() string {
	return fmt.Sprintf("%s %s %d %s", c.Registry, c.Class, len(c.Lines), c.Tree().Root())
}

// State is the ten components of one day.
type State struct {
	Date       string
	Components []*Component
	Expires    map[string][]int64 // parallel to the vrp lines, by registry; nil if unknown
	VRPsAt     time.Time          // when the VRPs were validated
}

// Component returns one component, or nil.
func (s *State) Component(registry, class string) *Component {
	for _, c := range s.Components {
		if c.Registry == registry && c.Class == class {
			return c
		}
	}
	return nil
}

// Root is the state root: the Merkle root over the component leaves.
func (s *State) Root() merkle.Hash {
	leaves := make([]string, len(s.Components))
	for i, c := range s.Components {
		leaves[i] = c.Leaf()
	}
	return merkle.Root(leaves)
}

// VRPs decodes every VRP of the state.
func (s *State) VRPs() ([]VRP, error) {
	var out []VRP
	for _, c := range s.Components {
		if c.Class != "vrp" {
			continue
		}
		for _, l := range c.Lines {
			v, err := ParseVRP(l)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
	}
	return out, nil
}

// Input is a raw file the state was computed from.
type Input struct {
	Name string // without the compression suffix
	Size int
	Hash merkle.Hash // of the uncompressed bytes
}

// ReadFile reads a file, or the same file with .gz or .bz2 added, uncompressed.
func ReadFile(path string) ([]byte, error) {
	for _, suffix := range []string{"", ".gz", ".bz2"} {
		f, err := os.Open(path + suffix)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		defer f.Close()
		return Uncompress(path+suffix, f)
	}
	return nil, fmt.Errorf("%s: %w", path, fs.ErrNotExist)
}

// Uncompress reads r according to the suffix of name.
func Uncompress(name string, r io.Reader) ([]byte, error) {
	switch filepath.Ext(name) {
	case ".gz":
		z, err := gzip.NewReader(r)
		if err != nil {
			return nil, err
		}
		return io.ReadAll(z)
	case ".bz2":
		return io.ReadAll(bzip2.NewReader(r))
	}
	return io.ReadAll(r)
}

// RegistryFileName is the name every registry gives its file of one day.
func RegistryFileName(registry, date string) string {
	return "delegated-" + registry + "-extended-" + strings.ReplaceAll(date, "-", "")
}

// VRPFileName is where the validator's JSON goes in an input directory.
const VRPFileName = "vrps.json"

// Build computes the state of a day from the raw files in dir. A component whose
// file is missing or not intact is carried over from prev, with the day it was
// last intact; without prev that is an error. The problems it met are returned.
func Build(date, dir string, prev *State) (*State, []Input, []error, error) {
	if _, err := time.Parse(time.DateOnly, date); err != nil {
		return nil, nil, nil, fmt.Errorf("the date must be YYYY-MM-DD: %v", err)
	}
	var (
		s      = &State{Date: date}
		inputs []Input
		faults []error
	)
	take := func(name string) ([]byte, error) {
		data, err := ReadFile(filepath.Join(dir, name))
		if err == nil {
			inputs = append(inputs, Input{name, len(data), merkle.Sum(data)})
		}
		return data, err
	}
	regs := map[string][]string{}
	for _, r := range Registries {
		data, err := take(RegistryFileName(r, date))
		if err == nil {
			regs[r], err = ParseRegistryFile(r, data)
		}
		if err != nil {
			faults = append(faults, fmt.Errorf("%s registrations: %w", r, err))
		}
	}
	val := &Validated{}
	if data, err := take(VRPFileName); err != nil {
		faults = append(faults, fmt.Errorf("VRPs: %w", err))
	} else if v, err := ParseValidated(data); err != nil {
		faults = append(faults, fmt.Errorf("VRPs: %w", err))
	} else {
		val = v
		s.Expires, s.VRPsAt = v.Expires, v.At
	}
	for _, r := range Registries {
		for _, class := range Classes {
			c := &Component{Registry: r, Class: class, AsOf: date, Lines: regs[r]}
			if class == "vrp" {
				c.Lines = val.Lines[r]
				if len(c.Lines) == 0 && val.Lines != nil {
					faults = append(faults, fmt.Errorf("%s VRPs: the validator returned none under this trust anchor", r))
				}
			}
			if len(c.Lines) == 0 {
				if prev == nil || prev.Component(r, class) == nil {
					return nil, nil, faults, fmt.Errorf("no intact %s %s component and no earlier state to carry it from: %w", r, class, errors.Join(faults...))
				}
				c = prev.Component(r, class)
				if class == "vrp" && s.Expires != nil {
					delete(s.Expires, r)
				}
			}
			s.Components = append(s.Components, c)
		}
	}
	return s, inputs, faults, nil
}

// Write stores the components as text files in dir: <registry>.<class>, plus
// <registry>.vrp.expires where the validator gave expiry times.
func (s *State) Write(dir string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	var meta strings.Builder
	fmt.Fprintf(&meta, "date %s\n", s.Date)
	if !s.VRPsAt.IsZero() {
		fmt.Fprintf(&meta, "vrps-at %s\n", s.VRPsAt.UTC().Format(time.RFC3339))
	}
	for _, c := range s.Components {
		fmt.Fprintf(&meta, "as-of %s %s %s\n", c.Registry, c.Class, c.AsOf)
		if err := writeLines(filepath.Join(dir, c.Registry+"."+c.Class), c.Lines); err != nil {
			return err
		}
	}
	for r, times := range s.Expires {
		lines := make([]string, len(times))
		for i, t := range times {
			lines[i] = strconv.FormatInt(t, 10)
		}
		if err := writeLines(filepath.Join(dir, r+".vrp.expires"), lines); err != nil {
			return err
		}
	}
	return os.WriteFile(filepath.Join(dir, "state"), []byte(meta.String()), 0o644)
}

func writeLines(path string, lines []string) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	w := bufio.NewWriterSize(f, 1<<20)
	for _, l := range lines {
		w.WriteString(l)
		w.WriteByte('\n')
	}
	return errors.Join(w.Flush(), f.Close())
}

func readLines(path string) ([]string, error) {
	data, err := ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(data) == 0 {
		return nil, nil
	}
	return strings.Split(string(bytes.TrimSuffix(data, []byte("\n"))), "\n"), nil
}

// Read loads what Write stored.
func Read(dir string) (*State, error) {
	meta, err := readLines(filepath.Join(dir, "state"))
	if err != nil {
		return nil, err
	}
	s := &State{Expires: map[string][]int64{}}
	asOf := map[string]string{}
	for _, l := range meta {
		switch f := strings.Fields(l); {
		case len(f) == 2 && f[0] == "date":
			s.Date = f[1]
		case len(f) == 2 && f[0] == "vrps-at":
			if s.VRPsAt, err = time.Parse(time.RFC3339, f[1]); err != nil {
				return nil, err
			}
		case len(f) == 4 && f[0] == "as-of":
			asOf[f[1]+"."+f[2]] = f[3]
		}
	}
	for _, r := range Registries {
		for _, class := range Classes {
			c := &Component{Registry: r, Class: class, AsOf: asOf[r+"."+class]}
			if c.Lines, err = readLines(filepath.Join(dir, r+"."+class)); err != nil {
				return nil, err
			}
			if !slices.IsSorted(c.Lines) {
				return nil, fmt.Errorf("%s.%s is not in byte order", r, class)
			}
			s.Components = append(s.Components, c)
		}
		times, err := readLines(filepath.Join(dir, r+".vrp.expires"))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		for _, t := range times {
			n, err := strconv.ParseInt(t, 10, 64)
			if err != nil {
				return nil, err
			}
			s.Expires[r] = append(s.Expires[r], n)
		}
		if len(s.Expires[r]) != len(s.Component(r, "vrp").Lines) {
			return nil, fmt.Errorf("%s: %d expiry times for %d VRPs", r, len(s.Expires[r]), len(s.Component(r, "vrp").Lines))
		}
	}
	return s, nil
}

// Load reads a state directory, or computes the state from a directory of raw files.
func Load(dir string) (*State, error) {
	if _, err := os.Stat(filepath.Join(dir, "state")); err == nil {
		return Read(dir)
	}
	date, err := InputDate(dir)
	if err != nil {
		return nil, err
	}
	s, _, faults, err := Build(date, dir, nil)
	if err == nil && len(faults) > 0 {
		err = errors.Join(faults...)
	}
	return s, err
}

// InputDate finds the day of the raw files in dir.
func InputDate(dir string) (string, error) {
	found, _ := filepath.Glob(filepath.Join(dir, "delegated-ripencc-extended-*"))
	for _, f := range found {
		d := strings.TrimPrefix(filepath.Base(f), "delegated-ripencc-extended-")
		d, _, _ = strings.Cut(d, ".")
		if t, err := time.Parse("20060102", d); err == nil {
			return t.Format(time.DateOnly), nil
		}
	}
	return "", fmt.Errorf("%s holds neither a state nor the registries' files of a day", dir)
}
