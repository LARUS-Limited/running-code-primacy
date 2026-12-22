// Copyright Lu Heng (卢恒), heng.lu
// SPDX-License-Identifier: Apache-2.0

package continuity

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"runningcode/internal/merkle"
	"runningcode/internal/slurm"
	"runningcode/internal/state"
	"runningcode/internal/statelog"
)

// Proof shows that every assertion of a SLURM file was a VRP of a logged state.
// RFC 8416 section 6 asks each relying party to make sure of the authenticity and
// integrity of the SLURM files it uses, and leaves the means open. This is one.
type Proof struct {
	Date string      `json:"date"`
	Root string      `json:"root"`
	VRPs []Inclusion `json:"vrps"`
}

// Inclusion is the audit path of one VRP line in its component.
type Inclusion struct {
	Line  string   `json:"vrp"`
	Index int      `json:"index"`
	Path  []string `json:"path"`
}

// Prove makes the proof for the assertions of f from the state they were taken from.
func Prove(s *state.State, f *slurm.File) (*Proof, error) {
	p := &Proof{Date: s.Date, Root: s.Root().String(), VRPs: []Inclusion{}}
	for _, a := range f.Assertions.Prefix {
		found := false
		for _, r := range state.Registries {
			v := a.VRP()
			v.TA = r
			c := s.Component(r, "vrp")
			i, ok := slices.BinarySearch(c.Lines, v.Line())
			if !ok {
				continue
			}
			x := Inclusion{Line: v.Line(), Index: i, Path: []string{}}
			for _, h := range c.Tree().Prove(i) {
				x.Path = append(x.Path, h.String())
			}
			p.VRPs = append(p.VRPs, x)
			found = true
			break
		}
		if !found {
			return nil, fmt.Errorf("the state of %s holds no VRP %s", s.Date, a.VRP().Line())
		}
	}
	return p, nil
}

// Text is the proof as a file.
func (p *Proof) Text() ([]byte, error) {
	b, err := json.MarshalIndent(p, "", " ")
	return append(b, '\n'), err
}

// CheckProof verifies that every assertion of f is a VRP of the state whose root
// the log entry e carries. It needs neither the state nor any registry.
func CheckProof(f *slurm.File, data []byte, e *statelog.Entry) error {
	var p Proof
	if err := json.Unmarshal(data, &p); err != nil {
		return fmt.Errorf("not a proof: %w", err)
	}
	if p.Date != e.Date || p.Root != e.Root.String() {
		return fmt.Errorf("the proof is for %s %s, the log entry for %s %s", p.Date, p.Root, e.Date, e.Root)
	}
	proven := map[state.VRP]bool{}
	for _, x := range p.VRPs {
		v, err := state.ParseVRP(x.Line)
		if err != nil {
			return err
		}
		size, root, err := e.Component(v.TA, "vrp")
		if err != nil {
			return err
		}
		path := make([]merkle.Hash, len(x.Path))
		for i, h := range x.Path {
			if path[i], err = merkle.ParseHash(h); err != nil {
				return err
			}
		}
		if !merkle.Verify(x.Line, x.Index, size, path, root) {
			return fmt.Errorf("%s is not in the state of %s", x.Line, e.Date)
		}
		proven[bare(v)] = true
	}
	var missing []string
	for _, a := range f.Assertions.Prefix {
		if !proven[a.VRP()] {
			missing = append(missing, strings.TrimPrefix(a.VRP().Line(), "|"))
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("%d assertions have no proof, the first is %s", len(missing), missing[0])
	}
	return nil
}
