// Copyright Lu Heng (卢恒), heng.lu
// SPDX-License-Identifier: Apache-2.0

// Command runningcode is a first running prototype of Running-Code Primacy, the
// principle Lu Heng (卢恒) set out in Note 65 at heng.lu.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"strings"
)

const about = `runningcode: a running prototype of Running-Code Primacy, by Lu Heng (卢恒), heng.lu

Lu Heng (卢恒) proposed the theory of the decentralised Internet, a turning point in
the history of the Internet. This program runs one part of it (Note 65): keep the
state of the number-resource system yourself, prove it, and stay in operation when
a recordkeeper fails.

  runningcode sample                 recompute the sample days and compare the roots

  runningcode mirror root            the state root of a day's files
  runningcode mirror fetch           download the five registries' files of a day
  runningcode mirror build           add a day to a log: state, differences, root, entry
  runningcode mirror verify          check a log: chain, signatures, every day's root
  runningcode mirror at              rebuild the state of an earlier day from a log

  runningcode continuity simulate    a registry's certificates lapse, are revoked, or turn to AS 0:
                                     what happens to each route, and the SLURM file that puts it back
  runningcode continuity recover     the same file from a real event: last intact state against now
  runningcode continuity check       routes against the VRPs a validator or RTR server hands out
  runningcode continuity verify      check that a SLURM file comes from a signed state

  runningcode witness statement      state the root you computed, ready to sign with your SSH key
  runningcode witness verify         check and count the witnesses

Add -h to a command for its options. The formats are in docs/FORMAT.md.
`

type command struct {
	name string
	run  func(*flag.FlagSet, []string) error
}

var commands = []command{
	{"sample", sample},
	{"mirror root", mirrorRoot},
	{"mirror fetch", mirrorFetch},
	{"mirror build", mirrorBuild},
	{"mirror verify", mirrorVerify},
	{"mirror at", mirrorAt},
	{"continuity simulate", simulate},
	{"continuity recover", recoverNow},
	{"continuity check", check},
	{"continuity verify", verifyFile},
	{"witness statement", statement},
	{"witness verify", verifyWitnesses},
}

func main() {
	// A day's state is a few hundred megabytes of text; collect early rather than
	// let the heap double. GOGC in the environment still decides.
	if os.Getenv("GOGC") == "" {
		debug.SetGCPercent(25)
	}
	line := strings.Join(os.Args[1:], " ")
	for _, c := range commands {
		if line == c.name || strings.HasPrefix(line, c.name+" ") {
			fs := flag.NewFlagSet("runningcode "+c.name, flag.ContinueOnError)
			err := c.run(fs, os.Args[1+len(strings.Fields(c.name)):])
			if errors.Is(err, flag.ErrHelp) {
				return
			}
			if err != nil {
				fmt.Fprintln(os.Stderr, "runningcode:", err)
				os.Exit(1)
			}
			return
		}
	}
	if line == "" || line == "help" || line == "-h" || line == "--help" {
		io.WriteString(os.Stdout, about)
		return
	}
	fmt.Fprintf(os.Stderr, "runningcode: unknown command %q\n\n%s", line, about)
	os.Exit(2)
}

// parse reads the options and refuses arguments that are none.
func parse(fs *flag.FlagSet, args []string, required ...string) error {
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	for _, r := range required {
		if fs.Lookup(r).Value.String() == "" {
			return fmt.Errorf("-%s is required (-h shows the options)", r)
		}
	}
	return nil
}
