// Copyright Lu Heng (卢恒), heng.lu
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"runningcode/internal/sshsig"
	"runningcode/internal/state"
	"runningcode/internal/statelog"
	"runningcode/internal/witness"
)

func statement(fs *flag.FlagSet, args []string) error {
	in := fs.String("in", "", "directory with the day's files: the root is computed from them")
	name := fs.String("name", "", "your name in WITNESSES, such as as64500")
	basis := fs.String("basis", "", `where the files came from, such as "the sample in the repository" or "downloaded from the registries"`)
	if err := parse(fs, args, "in", "name", "basis"); err != nil {
		return err
	}
	s, err := state.Load(*in)
	if err != nil {
		return err
	}
	w := witness.Statement{Date: s.Date, Root: s.Root(), Name: *name, Basis: *basis}
	if err := w.Check(); err != nil {
		return err
	}
	os.Stdout.Write(w.Text())
	return nil
}

func verifyWitnesses(fs *flag.FlagSet, args []string) error {
	repo := fs.String("repo", ".", "directory with WITNESSES and statements/")
	logs := fs.String("log", "sample/log", "log directories that hold the roots, separated by commas")
	if err := parse(fs, args); err != nil {
		return err
	}
	signers, err := sshsig.ReadSigners(filepath.Join(*repo, "WITNESSES"))
	if err != nil {
		return err
	}
	days, err := statelog.Dates(filepath.Join(*repo, "statements"))
	if err != nil {
		return err
	}
	outside, bad := map[string]bool{}, 0
	for _, day := range days {
		var entry *statelog.Entry
		for _, dir := range strings.Split(*logs, ",") {
			if entry, err = statelog.Read(dir, day); err == nil {
				break
			}
		}
		if err != nil {
			return err
		}
		fmt.Printf("%s  %s\n", day, entry.Root)
		list, err := witness.Day(filepath.Join(*repo, "statements", day), day, entry.Root, signers)
		if err != nil {
			return err
		}
		for _, w := range list {
			switch {
			case w.Err != nil:
				bad++
				fmt.Printf("  %-20s NOT COUNTED: %v\n", w.Name, w.Err)
			case w.Outside():
				outside[w.Name] = true
				fmt.Printf("  %-20s same root, signed. %s. Files: %s\n", w.Name, w.Network, w.Basis)
			default:
				fmt.Printf("  %-20s same root, signed. The project's own machine, not counted. Files: %s\n", w.Name, w.Basis)
			}
		}
	}
	fmt.Printf("outside networks that computed the same root: %d\n", len(outside))
	if bad > 0 {
		return fmt.Errorf("statements that do not hold: %d", bad)
	}
	return nil
}
