// Copyright Lu Heng (卢恒), heng.lu
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"runningcode/internal/fetch"
	"runningcode/internal/merkle"
	"runningcode/internal/sshsig"
	"runningcode/internal/state"
	"runningcode/internal/statelog"
)

// logNamespace is what log entries are signed for (ssh-keygen -n).
const logNamespace = "state-log"

func printState(s *state.State) {
	for _, c := range s.Components {
		fmt.Printf("  %-8s %-4s %8d  %s\n", c.Registry, c.Class, len(c.Lines), c.Tree().Root())
	}
}

func mirrorRoot(fs *flag.FlagSet, args []string) error {
	in := fs.String("in", "", "directory with the day's files, or with a state")
	if err := parse(fs, args, "in"); err != nil {
		return err
	}
	s, err := state.Load(*in)
	if err != nil {
		return err
	}
	fmt.Println("date", s.Date)
	printState(s)
	fmt.Println("root", s.Root())
	return nil
}

func mirrorFetch(fs *flag.FlagSet, args []string) error {
	date := fs.String("date", "", "the day, YYYY-MM-DD: the files are complete after 00:20 UTC of the next day")
	out := fs.String("out", "", "directory to put them in")
	if err := parse(fs, args, "date", "out"); err != nil {
		return err
	}
	return fetch.Day(context.Background(), *date, *out)
}

// latest loads the newest entry of a log and the state that goes with it.
func latest(data string) (*statelog.Entry, *state.State, error) {
	chain, err := statelog.ReadChain(filepath.Join(data, "log"))
	if err != nil || len(chain) == 0 {
		return nil, nil, err
	}
	last := chain[len(chain)-1]
	s, err := state.Read(filepath.Join(data, "state"))
	if err != nil {
		return nil, nil, err
	}
	if s.Date != last.Date || s.Root() != last.Root {
		return nil, nil, fmt.Errorf("the state in %s is %s %s, the log ends at %s %s", data, s.Date, s.Root(), last.Date, last.Root)
	}
	return last, s, nil
}

func mirrorBuild(fs *flag.FlagSet, args []string) error {
	in := fs.String("in", "", "directory with the day's files and "+state.VRPFileName)
	data := fs.String("data", "", "directory of the log")
	date := fs.String("date", "", "the day (default: the day of the files)")
	if err := parse(fs, args, "in", "data"); err != nil {
		return err
	}
	if *date == "" {
		d, err := state.InputDate(*in)
		if err != nil {
			return err
		}
		*date = d
	}
	last, prev, err := latest(*data)
	if err != nil {
		return err
	}
	s, inputs, faults, err := state.Build(*date, *in, prev)
	if err != nil {
		return err
	}
	for _, f := range faults {
		fmt.Fprintln(os.Stderr, "carried over from the last intact day:", f)
	}
	var d state.Diff
	if prev != nil {
		d = state.Compare(prev, s)
	}
	e, err := statelog.New(s, inputs, last, d)
	if err != nil {
		return err
	}
	files := map[string][]byte{"log/" + *date: e.Text()}
	if prev != nil {
		changes, err := state.Changes(prev, s, d)
		if err != nil {
			return err
		}
		files["diff/"+*date] = d.Text()
		files["changes/"+*date+".txt"] = []byte(state.Report(prev.Date, s.Date, changes))
	}
	if err := s.Write(filepath.Join(*data, "state")); err != nil {
		return err
	}
	for name, content := range files {
		path := filepath.Join(*data, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(path, content, 0o644); err != nil {
			return err
		}
	}
	os.Stdout.Write(e.Text())
	return nil
}

// walk rebuilds every earlier state from the newest one and calls each for it.
func walk(data string, each func(e *statelog.Entry, s *state.State) (stop bool, err error)) error {
	chain, err := statelog.ReadChain(filepath.Join(data, "log"))
	if err != nil {
		return err
	}
	last, s, err := latest(data)
	if err != nil {
		return err
	}
	if last == nil {
		return fmt.Errorf("%s holds no log", data)
	}
	for i := len(chain) - 1; ; i-- {
		e := chain[i]
		if s.Root() != e.Root {
			return fmt.Errorf("%s: the state gives %s, the log says %s", e.Date, s.Root(), e.Root)
		}
		s.Date = e.Date
		if stop, err := each(e, s); stop || err != nil || i == 0 {
			return err
		}
		text, err := state.ReadFile(filepath.Join(data, "diff", e.Date))
		if err != nil {
			return err
		}
		if merkle.Sum(text) != e.Diff.Hash {
			return fmt.Errorf("%s: the differences are not those the log names", e.Date)
		}
		if s, err = s.Apply(state.ParseDiff(text).Reverse()); err != nil {
			return fmt.Errorf("%s: %w", e.Date, err)
		}
	}
}

func mirrorVerify(fs *flag.FlagSet, args []string) error {
	data := fs.String("data", "", "directory of the log")
	signers := fs.String("signers", "", "file of the keys that may sign the log, in the allowed_signers format")
	if err := parse(fs, args, "data"); err != nil {
		return err
	}
	var keys []sshsig.Signer
	if *signers != "" {
		var err error
		if keys, err = sshsig.ReadSigners(*signers); err != nil {
			return err
		}
	}
	days := 0
	err := walk(*data, func(e *statelog.Entry, s *state.State) (bool, error) {
		by := "not checked for a signature"
		if *signers != "" {
			who, err := signed(filepath.Join(*data, "log", e.Date), e.Text(), keys)
			if err != nil {
				return true, err
			}
			by = "signed by " + who
		}
		fmt.Printf("%s  %s  recomputed, %s\n", e.Date, e.Root, by)
		days++
		return false, nil
	})
	if err == nil {
		fmt.Printf("%d day(s): the chain is whole and every root follows from the state and the differences\n", days)
	}
	return err
}

func signed(path string, text []byte, keys []sshsig.Signer) (string, error) {
	sig, err := os.ReadFile(path + ".sig")
	if err != nil {
		return "", err
	}
	k, err := sshsig.Verify(text, sig, logNamespace, keys)
	if err != nil {
		return "", fmt.Errorf("%s: %w", path, err)
	}
	return k.Name, nil
}

func mirrorAt(fs *flag.FlagSet, args []string) error {
	data := fs.String("data", "", "directory of the log")
	date := fs.String("date", "", "the day to rebuild, YYYY-MM-DD")
	out := fs.String("out", "", "directory for the state")
	if err := parse(fs, args, "data", "date", "out"); err != nil {
		return err
	}
	found := false
	err := walk(*data, func(e *statelog.Entry, s *state.State) (bool, error) {
		if e.Date != *date {
			return false, nil
		}
		found = true
		for i, c := range e.Components {
			s.Components[i].AsOf = c.AsOf
		}
		s.VRPsAt = e.VRPsAt
		fmt.Println(e.Date, e.Root)
		return true, s.Write(*out)
	})
	if err == nil && !found {
		err = fmt.Errorf("the log has no entry for %s", *date)
	}
	return err
}

// sample recomputes the days shipped with the program and compares every byte.
func sample(flags *flag.FlagSet, args []string) error {
	dir := flags.String("dir", "/sample", "the sample directory")
	signers := flags.String("signers", "", "also check the signatures, against this allowed_signers file")
	if err := parse(flags, args); err != nil {
		return err
	}
	chain, err := statelog.ReadChain(filepath.Join(*dir, "log"))
	if err != nil {
		return err
	}
	if len(chain) == 0 {
		return fmt.Errorf("%s/log is empty", *dir)
	}
	var keys []sshsig.Signer
	if *signers != "" {
		if keys, err = sshsig.ReadSigners(*signers); err != nil {
			return err
		}
	}
	var prev *state.State
	var last *statelog.Entry
	for _, want := range chain {
		s, inputs, faults, err := state.Build(want.Date, filepath.Join(*dir, want.Date), prev)
		if err := errors.Join(append(faults, err)...); err != nil {
			return err
		}
		var d state.Diff
		if prev != nil {
			d = state.Compare(prev, s)
			published, err := state.ReadFile(filepath.Join(*dir, "diff", want.Date))
			if err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
			if err == nil && !bytes.Equal(published, d.Text()) {
				return fmt.Errorf("%s: the differences are not the published ones", want.Date)
			}
		}
		got, err := statelog.New(s, inputs, last, d)
		if err != nil {
			return err
		}
		fmt.Println(want.Date)
		printState(s)
		fmt.Println("  root          ", got.Root)
		if !bytes.Equal(got.Text(), want.Text()) {
			return fmt.Errorf("%s: NOT the published entry, which has root %s", want.Date, want.Root)
		}
		if keys != nil {
			who, err := signed(filepath.Join(*dir, "log", want.Date), want.Text(), keys)
			if err != nil {
				return err
			}
			fmt.Println("  the published root, signed by", who)
		} else {
			fmt.Println("  the published root")
		}
		prev, last = s, got
	}
	return nil
}
