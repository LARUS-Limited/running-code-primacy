// Copyright Lu Heng (卢恒), heng.lu
// SPDX-License-Identifier: Apache-2.0

package statelog

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"runningcode/internal/merkle"
	"runningcode/internal/state"
)

func day(t *testing.T, date string, prev *Entry, vrp string) *Entry {
	t.Helper()
	s := &state.State{Date: date, VRPsAt: time.Date(2026, 12, 20, 5, 0, 0, 0, time.UTC)}
	for _, r := range state.Registries {
		s.Components = append(s.Components,
			&state.Component{Registry: r, Class: "reg", Lines: []string{r + "|asn|1|1||||"}, AsOf: date},
			&state.Component{Registry: r, Class: "vrp", Lines: []string{r + "|" + vrp}, AsOf: date})
	}
	e, err := New(s, []state.Input{{Name: "f", Size: 3, Hash: merkle.Sum([]byte("abc"))}}, prev, state.Diff{"- vrp x", "+ vrp y", "+ vrp z"})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestChain(t *testing.T) {
	a := day(t, "2026-12-20", nil, "10.0.0.0/8|8|1")
	b := day(t, "2026-12-21", a, "10.0.0.0/8|8|2")
	c := day(t, "2026-12-22", b, "10.0.0.0/8|8|3")
	if b.Diff.Removed != 1 || b.Diff.Added != 2 {
		t.Errorf("counts %+v", b.Diff)
	}
	dir := t.TempDir()
	write := func(e *Entry, text []byte) {
		if err := os.WriteFile(filepath.Join(dir, e.Date), text, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, e := range []*Entry{a, b, c} {
		write(e, e.Text())
	}
	chain, err := ReadChain(dir)
	if err != nil || len(chain) != 3 {
		t.Fatal(err)
	}
	// A change to a past day shows, even when that day's entry is made anew.
	write(b, day(t, "2026-12-21", a, "10.0.0.0/8|8|9").Text())
	if _, err := ReadChain(dir); err == nil {
		t.Error("a rewritten day was accepted")
	}
	write(b, b.Text())
	os.Remove(filepath.Join(dir, a.Date))
	if _, err := ReadChain(dir); err == nil {
		t.Error("a log without its beginning was accepted")
	}
	if _, err := New(&state.State{Date: "2026-12-20"}, nil, b, nil); err == nil {
		t.Error("a day was added before the end of the log")
	}
}

func TestCanonicalOnly(t *testing.T) {
	text := string(day(t, "2026-12-20", nil, "10.0.0.0/8|8|1").Text())
	if _, err := Parse([]byte(text)); err != nil {
		t.Fatal(err)
	}
	for name, s := range map[string]string{
		"extra space":    strings.Replace(text, "date: ", "date:  ", 1),
		"extra line":     text + "note: x\n",
		"blank line":     text + "\n",
		"other root":     strings.Replace(text, "root: sha256:", "root: sha256:0", 1),
		"other count":    strings.Replace(text, "arin reg 1 ", "arin reg 2 ", 1),
		"no end of line": strings.TrimSuffix(text, "\n"),
		"nothing":        "",
	} {
		if _, err := Parse([]byte(s)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
