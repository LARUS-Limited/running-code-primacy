// Copyright Lu Heng (卢恒), heng.lu
// SPDX-License-Identifier: Apache-2.0

package witness

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"runningcode/internal/merkle"
	"runningcode/internal/sshsig"
)

// The statements and signatures in testdata were made with OpenSSH's ssh-keygen.
func TestDay(t *testing.T) {
	signers, err := sshsig.ReadSigners("testdata/WITNESSES")
	if err != nil {
		t.Fatal(err)
	}
	list, err := Day("testdata/2026-12-21", "2026-12-21", merkle.Sum([]byte("the state")), signers)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]struct{ holds, outside bool }{
		"as64500":     {true, true},
		"self-server": {true, false},
		"as64501":     {false, true}, // another root
		"as64502":     {false, true}, // signed with as64500's key
		"as64503":     {false, true}, // no signature
		"as64504":     {false, true}, // a statement by as64500 under another name
	}
	if len(list) != len(want) {
		t.Errorf("%d statements, want %d", len(list), len(want))
	}
	for _, w := range list {
		if x := want[w.Name]; (w.Err == nil) != x.holds || w.Outside() != x.outside {
			t.Errorf("%s: err %v, outside %v", w.Name, w.Err, w.Outside())
		}
	}
	mac := t.TempDir()
	if err := errors.Join(os.CopyFS(mac, os.DirFS("testdata/2026-12-21")), os.WriteFile(filepath.Join(mac, "._as64500"), []byte("x"), 0o644)); err != nil {
		t.Fatal(err)
	}
	if again, err := Day(mac, "2026-12-21", merkle.Sum([]byte("the state")), signers); err != nil || len(again) != len(want) {
		t.Errorf("with a hidden file: %d statements, want %d (%v)", len(again), len(want), err)
	}
	if list, err := Day("testdata/no-such-day", "2026-12-22", merkle.Hash{}, signers); err != nil || list != nil {
		t.Errorf("a day without witnesses: %v %v", list, err)
	}
}

func TestStatement(t *testing.T) {
	s := Statement{"2026-12-21", merkle.Sum([]byte("x")), "as64500", "the sample in the repository"}
	if got, err := Parse(s.Text()); err != nil || got != s {
		t.Errorf("%v %v", got, err)
	}
	for _, bad := range []Statement{
		{"21.12.2026", s.Root, s.Name, s.Basis}, {s.Date, s.Root, "../etc", s.Basis}, {s.Date, s.Root, s.Name, ""}, {s.Date, s.Root, s.Name, "a\nroot: b"},
	} {
		if bad.Check() == nil {
			t.Errorf("%+v was accepted", bad)
		}
	}
	if _, err := Parse(append(s.Text(), "note: x\n"...)); err == nil {
		t.Error("an extra line was accepted")
	}
}
