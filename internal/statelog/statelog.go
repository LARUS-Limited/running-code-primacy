// Copyright Lu Heng (卢恒), heng.lu
// SPDX-License-Identifier: Apache-2.0

// Package statelog is the append-only log of daily state roots. Every entry
// carries the hash of the one before it, so the newest entry fixes all of them.
// An entry holds nothing that depends on who computed it or when.
package statelog

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"runningcode/internal/merkle"
	"runningcode/internal/state"
)

// Header is the first line of every entry.
const Header = "number-resource state log v1"

// Entry is one day of the log.
type Entry struct {
	Date       string
	Previous   *merkle.Hash // hash of the previous entry's bytes; nil in the first
	Root       merkle.Hash
	Components []Component
	VRPsAt     time.Time   // when the VRPs were validated; zero if the day had none
	CCR        merkle.Hash // digest of all VRPs as in draft-ietf-sidrops-rpki-ccr
	Inputs     []state.Input
	Diff       *Diff // nil in the first entry
}

// Component is a component of the state and the day it was last intact.
type Component struct {
	Leaf string // "<registry> <class> <lines> <root>": its leaf in the state tree
	AsOf string
}

// Diff identifies the file of line differences from the previous day.
type Diff struct {
	Hash           merkle.Hash
	Removed, Added int
}

// New makes the entry that follows prev (nil for the first) for the state s.
func New(s *state.State, inputs []state.Input, prev *Entry, d state.Diff) (*Entry, error) {
	e := &Entry{Date: s.Date, Root: s.Root(), VRPsAt: s.VRPsAt, Inputs: inputs}
	for _, c := range s.Components {
		e.Components = append(e.Components, Component{c.Leaf(), c.AsOf})
	}
	vrps, err := s.VRPs()
	if err != nil {
		return nil, err
	}
	if e.CCR, err = state.CCRDigest(vrps); err != nil {
		return nil, err
	}
	if prev != nil {
		if prev.Date >= s.Date {
			return nil, fmt.Errorf("the log already reaches %s; it only grows", prev.Date)
		}
		h := merkle.Sum(prev.Text())
		e.Previous = &h
		e.Diff = &Diff{Hash: merkle.Sum(d.Text())}
		for _, l := range d {
			if l[0] == '-' {
				e.Diff.Removed++
			} else {
				e.Diff.Added++
			}
		}
	}
	return e, nil
}

// Text is the entry as it is stored, hashed and signed.
func (e *Entry) Text() []byte {
	var b bytes.Buffer
	line := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	line("%s", Header)
	line("date: %s", e.Date)
	if e.Previous == nil {
		line("previous: none")
	} else {
		line("previous: %s", e.Previous)
	}
	line("root: %s", e.Root)
	for _, c := range e.Components {
		line("component: %s as-of %s", c.Leaf, c.AsOf)
	}
	if !e.VRPsAt.IsZero() {
		line("vrps-at: %s", e.VRPsAt.UTC().Format(time.RFC3339))
	}
	line("ccr-vrps: %s", base64.StdEncoding.EncodeToString(e.CCR[:]))
	for _, i := range e.Inputs {
		line("input: %s %d %s", i.Hash, i.Size, i.Name)
	}
	if e.Diff != nil {
		line("diff: %s removed %d added %d", e.Diff.Hash, e.Diff.Removed, e.Diff.Added)
	}
	return b.Bytes()
}

// Parse reads an entry. It accepts only the exact bytes Text would write.
func Parse(data []byte) (*Entry, error) {
	e := &Entry{}
	fail := func(l string, err error) (*Entry, error) { return nil, fmt.Errorf("log entry: %q: %v", l, err) }
	lines := strings.Split(string(data), "\n")
	if lines[0] != Header {
		return nil, fmt.Errorf("not a log entry: it starts with %q", lines[0])
	}
	for _, l := range lines[1:] {
		key, v, _ := strings.Cut(l, ": ")
		f := strings.Fields(v)
		var err error
		switch {
		case key == "date":
			e.Date = v
			_, err = time.Parse(time.DateOnly, v)
		case key == "previous" && v == "none":
		case key == "previous":
			var h merkle.Hash
			h, err = merkle.ParseHash(v)
			e.Previous = &h
		case key == "root":
			e.Root, err = merkle.ParseHash(v)
		case key == "component" && len(f) == 6 && f[4] == "as-of":
			e.Components = append(e.Components, Component{strings.Join(f[:4], " "), f[5]})
		case key == "vrps-at":
			e.VRPsAt, err = time.Parse(time.RFC3339, v)
		case key == "ccr-vrps":
			var h []byte
			h, err = base64.StdEncoding.DecodeString(v)
			if len(h) != len(e.CCR) {
				err = errors.New("not a SHA-256 digest")
			}
			copy(e.CCR[:], h)
		case key == "input" && len(f) == 3:
			i := state.Input{Name: f[2]}
			if i.Hash, err = merkle.ParseHash(f[0]); err == nil {
				_, err = fmt.Sscan(f[1], &i.Size)
			}
			e.Inputs = append(e.Inputs, i)
		case key == "diff" && len(f) == 5:
			e.Diff = &Diff{}
			if e.Diff.Hash, err = merkle.ParseHash(f[0]); err == nil {
				_, err = fmt.Sscan(f[2]+" "+f[4], &e.Diff.Removed, &e.Diff.Added)
			}
		case l == "":
		default:
			err = errors.New("unknown line")
		}
		if err != nil {
			return fail(l, err)
		}
	}
	if !bytes.Equal(e.Text(), data) {
		return nil, errors.New("log entry is not in its one canonical form")
	}
	leaves := make([]string, len(e.Components))
	for i, c := range e.Components {
		leaves[i] = c.Leaf
	}
	if merkle.Root(leaves) != e.Root {
		return nil, fmt.Errorf("log entry %s: the components do not add up to the root", e.Date)
	}
	return e, nil
}

// Component returns the line count and root the entry gives for a component.
func (e *Entry) Component(registry, class string) (count int, root merkle.Hash, err error) {
	for _, c := range e.Components {
		f := strings.Fields(c.Leaf)
		if f[0] == registry && f[1] == class {
			if _, err = fmt.Sscan(f[2], &count); err == nil {
				root, err = merkle.ParseHash(f[3])
			}
			return count, root, err
		}
	}
	return 0, root, fmt.Errorf("log entry %s has no %s %s component", e.Date, registry, class)
}

var dated = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)

// Dates lists the days of the log in dir, ascending.
func Dates(dir string) ([]string, error) {
	files, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	var out []string
	for _, f := range files {
		if dated.MatchString(f.Name()) {
			out = append(out, f.Name())
		}
	}
	slices.Sort(out)
	return out, err
}

// Read loads one day's entry.
func Read(dir, date string) (*Entry, error) {
	data, err := os.ReadFile(filepath.Join(dir, date))
	if err != nil {
		return nil, err
	}
	e, err := Parse(data)
	if err == nil && e.Date != date {
		err = fmt.Errorf("the entry in %s is of %s", date, e.Date)
	}
	return e, err
}

// ReadChain loads the whole log and checks that every entry follows the one before.
func ReadChain(dir string) ([]*Entry, error) {
	dates, err := Dates(dir)
	if err != nil {
		return nil, err
	}
	var out []*Entry
	for i, d := range dates {
		e, err := Read(dir, d)
		if err != nil {
			return nil, err
		}
		switch {
		case i == 0 && e.Previous != nil:
			return nil, fmt.Errorf("the log starts at %s, which names an earlier entry", d)
		case i > 0 && (e.Previous == nil || *e.Previous != merkle.Sum(out[i-1].Text())):
			return nil, fmt.Errorf("the entry of %s does not follow the entry of %s", d, dates[i-1])
		}
		out = append(out, e)
	}
	return out, nil
}
