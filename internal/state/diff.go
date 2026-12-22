// Copyright Lu Heng (卢恒), heng.lu
// SPDX-License-Identifier: Apache-2.0

package state

import (
	"fmt"
	"slices"
	"strings"
)

// Diff is every line that differs between two states, in a fixed order:
// "- <class> <line>" for a line that went, "+ <class> <line>" for one that came.
// Applying it to the earlier state gives the later one, and the reverse.
type Diff []string

// Compare returns the difference from a to b.
func Compare(a, b *State) Diff {
	var d Diff
	for i, cb := range b.Components {
		ca := a.Components[i]
		x, y := ca.Lines, cb.Lines
		for len(x) > 0 || len(y) > 0 {
			switch {
			case len(y) == 0 || len(x) > 0 && x[0] < y[0]:
				d = append(d, "- "+cb.Class+" "+x[0])
				x = x[1:]
			case len(x) == 0 || y[0] < x[0]:
				d = append(d, "+ "+cb.Class+" "+y[0])
				y = y[1:]
			default:
				x, y = x[1:], y[1:]
			}
		}
	}
	return d
}

// Text is the diff as a file.
func (d Diff) Text() []byte {
	var b strings.Builder
	for _, l := range d {
		b.WriteString(l)
		b.WriteByte('\n')
	}
	return []byte(b.String())
}

// ParseDiff reads what Text wrote.
func ParseDiff(data []byte) Diff {
	if len(data) == 0 {
		return nil
	}
	return strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
}

// Reverse is the diff that undoes d.
func (d Diff) Reverse() Diff {
	r := make(Diff, len(d))
	for i, l := range d {
		sign := "+"
		if strings.HasPrefix(l, "+") {
			sign = "-"
		}
		r[i] = sign + l[1:]
	}
	return r
}

// Apply returns the state that d leads to from s. It refuses a diff that takes
// away a line s does not hold or adds one it already holds.
func (s *State) Apply(d Diff) (*State, error) {
	gone, come := map[string]map[string]bool{}, map[string][]string{}
	for _, l := range d {
		sign, rest, _ := strings.Cut(l, " ")
		class, line, ok := strings.Cut(rest, " ")
		registry, _, _ := strings.Cut(line, "|")
		key := registry + "." + class
		if !ok || !slices.Contains(Classes, class) || !slices.Contains(Registries, registry) {
			return nil, fmt.Errorf("bad diff line %q", l)
		}
		switch sign {
		case "-":
			if gone[key] == nil {
				gone[key] = map[string]bool{}
			}
			gone[key][line] = true
		case "+":
			come[key] = append(come[key], line)
		default:
			return nil, fmt.Errorf("bad diff line %q", l)
		}
	}
	out := &State{}
	for _, c := range s.Components {
		key := c.Registry + "." + c.Class
		if len(gone[key]) == 0 && len(come[key]) == 0 {
			out.Components = append(out.Components, c)
			continue
		}
		lines := make([]string, 0, len(c.Lines)+len(come[key]))
		for _, l := range c.Lines {
			if gone[key][l] {
				delete(gone[key], l)
				continue
			}
			lines = append(lines, l)
		}
		if len(gone[key]) > 0 {
			return nil, fmt.Errorf("the diff removes %d %s lines the state does not hold", len(gone[key]), key)
		}
		lines = append(lines, come[key]...)
		slices.Sort(lines)
		if n := len(lines); len(slices.Compact(lines)) != n {
			return nil, fmt.Errorf("the diff adds %s lines the state already holds", key)
		}
		out.Components = append(out.Components, &Component{Registry: c.Registry, Class: c.Class, Lines: lines})
	}
	return out, nil
}
