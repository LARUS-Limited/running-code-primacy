// Copyright Lu Heng (卢恒), heng.lu
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/csv"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"runningcode/internal/continuity"
	"runningcode/internal/rov"
	"runningcode/internal/slurm"
	"runningcode/internal/sshsig"
	"runningcode/internal/state"
	"runningcode/internal/statelog"
)

// asnFlag is an optional AS number, with or without "AS".
type asnFlag struct{ n *uint32 }

func (a *asnFlag) String() string {
	if a.n == nil {
		return ""
	}
	return strconv.FormatUint(uint64(*a.n), 10)
}

func (a *asnFlag) Set(s string) error {
	n, err := strconv.ParseUint(strings.TrimPrefix(strings.ToUpper(s), "AS"), 10, 32)
	if err != nil || n == 0 {
		return errors.New("not an AS number")
	}
	v := uint32(n)
	a.n = &v
	return nil
}

// routesFor reads the routes to judge, or takes those the ROAs name.
func routesFor(file string, minPeers int, s *state.State) ([]rov.Route, string, error) {
	if file == "" {
		vrps, err := s.VRPs()
		return continuity.RoutesOf(vrps), "the prefix and origin that each ROA names", err
	}
	routes, err := readRoutes(file, minPeers)
	source := "from " + file
	if minPeers > 0 {
		source += fmt.Sprintf(", seen by at least %d peers", minPeers)
	}
	return routes, source, err
}

// readRoutes reads a file of routes, or all files in a directory.
func readRoutes(path string, minPeers int) ([]rov.Route, error) {
	files := []string{path}
	if info, err := os.Stat(path); err == nil && info.IsDir() {
		if files, err = filepath.Glob(filepath.Join(path, "*")); err != nil {
			return nil, err
		}
	}
	var out []rov.Route
	for _, f := range files {
		r, err := os.Open(f)
		if err != nil {
			return nil, err
		}
		data, err := state.Uncompress(f, r)
		r.Close()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		routes, err := continuity.ParseRoutes(data, minPeers)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		out = append(out, routes...)
	}
	slices.SortFunc(out, rov.Compare)
	return slices.Compact(out), nil
}

func note(s *state.State) string {
	return fmt.Sprintf("last intact state %s, %s", s.Date, s.Root())
}

func simulate(fs *flag.FlagSet, args []string) error {
	var asn asnFlag
	dir := fs.String("state", "/sample/2026-12-21", "the last intact state, or a day's files")
	rir := fs.String("rir", "", "the registry: "+strings.Join(state.Registries, ", "))
	mode := fs.String("mode", "", "expire, revoke or as0")
	fs.Var(&asn, "asn", "tell it for this network (default: for everyone under the registry)")
	after := fs.Duration("after", 0, "expire: look this long after the VRPs were validated, such as 24h (default: when all have lapsed)")
	file := fs.String("routes", "", "routes to judge: a file or a directory of files, such as RIS whois dumps (default: the prefix and origin each ROA names)")
	peers := fs.Int("peers", 0, "leave out routes that fewer peers see (third column of a RIS whois dump)")
	out := fs.String("out", "", "directory for report.txt, routes.csv, slurm.json and proof.json")
	vrps := fs.Bool("vrps", false, "also write vrps-before.json and vrps-after.json, to load into an RTR server")
	if err := parse(fs, args, "rir", "mode"); err != nil {
		return err
	}
	if *rir == "ripe" {
		*rir = "ripencc"
	}
	s, err := state.Load(*dir)
	if err != nil {
		return err
	}
	routes, source, err := routesFor(*file, *peers, s)
	if err != nil {
		return err
	}
	res, err := continuity.Simulate(s, continuity.Scenario{Registry: *rir, Mode: *mode, ASN: asn.n, After: *after}, routes, note(s))
	if err != nil {
		return err
	}
	report := res.Report(s, source, len(routes))
	fmt.Print(report)
	if *out == "" {
		return nil
	}
	if err := os.MkdirAll(*out, 0o755); err != nil {
		return err
	}
	if err := writeRecovery(*out, s, res.Recovery, asn.n != nil); err != nil {
		return err
	}
	if *vrps {
		before, err := s.VRPs()
		if err != nil {
			return err
		}
		for name, list := range map[string][]state.VRP{"vrps-before.json": before, "vrps-after.json": res.Event.After} {
			f, err := os.Create(filepath.Join(*out, name))
			if err != nil {
				return err
			}
			if err := errors.Join(state.WriteVRPs(f, list, s.VRPsAt), f.Close()); err != nil {
				return err
			}
		}
	}
	return errors.Join(os.WriteFile(filepath.Join(*out, "report.txt"), []byte(report), 0o644),
		os.WriteFile(filepath.Join(*out, "routes.csv"), res.CSV(), 0o644))
}

// writeRecovery writes the SLURM file and, for a single network, its proof.
func writeRecovery(dir string, s *state.State, r *continuity.Recovery, prove bool) error {
	text, err := r.File.Text()
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "slurm.json"), text, 0o644); err != nil || !prove {
		return err
	}
	p, err := continuity.Prove(s, r.File)
	if err != nil {
		return err
	}
	if text, err = p.Text(); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "proof.json"), text, 0o644)
}

func recoverNow(fs *flag.FlagSet, args []string) error {
	var asn asnFlag
	dir := fs.String("state", "", "the last intact state, a day's files, or just the VRPs of a validator from before the event, as JSON or CSV")
	now := fs.String("now", "", "the VRPs of a validator now, as JSON or CSV")
	rir := fs.String("rir", "", "undo only what happened at this registry and leave the changes at the others (default: all of them)")
	fs.Var(&asn, "asn", "the network to recover (default: all)")
	file := fs.String("routes", "", "routes the network announces without a ROA, to filter AS 0 ROAs over them")
	out := fs.String("out", "", "directory for slurm.json and proof.json")
	if err := parse(fs, args, "state", "now", "out"); err != nil {
		return err
	}
	var s *state.State // nil when all there is are the VRPs
	var before []state.VRP
	var comment string
	if info, err := os.Stat(*dir); err == nil && !info.IsDir() {
		if before, err = readVRPs(*dir); err != nil {
			return err
		}
	} else {
		if s, err = state.Load(*dir); err != nil {
			return err
		}
		if before, err = s.VRPs(); err != nil {
			return err
		}
		comment = note(s)
	}
	held, err := readVRPs(*now)
	if err != nil {
		return err
	}
	if *rir == "ripe" {
		*rir = "ripencc"
	}
	if *rir != "" && !slices.ContainsFunc(before, func(v state.VRP) bool { return v.TA == *rir }) {
		return fmt.Errorf("%s has no VRPs of %q", *dir, *rir)
	}
	var routes []rov.Route
	if *file != "" {
		if routes, err = readRoutes(*file, 0); err != nil {
			return err
		}
	}
	r := continuity.Recover(before, held, *rir, asn.n, continuity.Interest(before, routes, asn.n), comment)
	fmt.Printf("%d assertions, %d filters\n", len(r.File.Assertions.Prefix), len(r.File.Filters.Prefix))
	if len(r.Zero) > 0 {
		fmt.Printf("%d of the assertions are for AS 0 over the same addresses, as before\n", len(r.Zero))
	}
	if len(r.Others) > 0 {
		fmt.Printf("%d of the assertions are for other networks inside the same prefixes\n", len(r.Others))
	}
	if len(r.Newer) > 0 {
		fmt.Printf("%d ROAs of other networks over the same addresses are newer than the state. They stay; filter those you do not know:\n", len(r.Newer))
		for _, v := range r.Newer {
			fmt.Printf("  %s-%d AS%d\n", v.Prefix, v.MaxLen, v.ASN)
		}
	}
	if err := os.MkdirAll(*out, 0o755); err != nil {
		return err
	}
	return writeRecovery(*out, s, r, asn.n != nil && s != nil)
}

func readVRPs(file string) ([]state.VRP, error) {
	data, err := state.ReadFile(file)
	if err != nil {
		return nil, err
	}
	return state.ParseVRPs(data)
}

func check(fs *flag.FlagSet, args []string) error {
	file := fs.String("vrps", "", "the VRPs that a validator or an RTR server hands out, as JSON or CSV")
	routes := fs.String("routes", "", "routes.csv of a simulation")
	column := fs.String("column", "with_slurm", "the column they should match: before, after or with_slurm")
	if err := parse(fs, args, "vrps", "routes"); err != nil {
		return err
	}
	vrps, err := readVRPs(*file)
	if err != nil {
		return err
	}
	f, err := os.Open(*routes)
	if err != nil {
		return err
	}
	defer f.Close()
	rows, err := csv.NewReader(f).ReadAll()
	if err != nil {
		return err
	}
	col := slices.Index(rows[0], *column)
	if col < 2 {
		return fmt.Errorf("%s has no column %q", *routes, *column)
	}
	table := rov.New(vrps)
	count, wrong := map[rov.Status]int{}, 0
	for _, row := range rows[1:] {
		r, err := continuity.ParseRoutes([]byte(row[0]+" "+row[1]), 0)
		if err != nil {
			return err
		}
		got := table.Validate(r[0], nil)
		count[got]++
		if string(got) != row[col] {
			wrong++
			if wrong <= 10 {
				fmt.Printf("%s %s is %s, expected %s\n", row[0], row[1], got, row[col])
			}
		}
	}
	fmt.Printf("%d VRPs; %d routes: %d Valid, %d Invalid, %d NotFound\n", len(vrps), len(rows)-1, count[rov.Valid], count[rov.Invalid], count[rov.NotFound])
	if wrong > 0 {
		return fmt.Errorf("%d routes are not as the column %s says", wrong, *column)
	}
	fmt.Printf("every route is as the column %s says\n", *column)
	return nil
}

func verifyFile(fs *flag.FlagSet, args []string) error {
	file := fs.String("slurm", "", "the SLURM file")
	proof := fs.String("proof", "", "its proof.json")
	entry := fs.String("entry", "", "the log entry of the day it was taken from")
	signers := fs.String("signers", "", "also check the entry's signature, against this allowed_signers file")
	if err := parse(fs, args, "slurm", "proof", "entry"); err != nil {
		return err
	}
	var data [3][]byte
	for i, p := range []string{*file, *proof, *entry} {
		var err error
		if data[i], err = os.ReadFile(p); err != nil {
			return err
		}
	}
	f, err := slurm.Parse(data[0])
	if err != nil {
		return err
	}
	e, err := statelog.Parse(data[2])
	if err != nil {
		return err
	}
	if err := continuity.CheckProof(f, data[1], e); err != nil {
		return err
	}
	fmt.Printf("%d assertions, each of them a VRP of the state of %s, %s\n", len(f.Assertions.Prefix), e.Date, e.Root)
	if n := len(f.Filters.Prefix); n > 0 {
		fmt.Printf("%d filters: read them, a filter is not part of any state\n", n)
	}
	if *signers == "" {
		return nil
	}
	keys, err := sshsig.ReadSigners(*signers)
	if err != nil {
		return err
	}
	who, err := signed(*entry, data[2], keys)
	if err == nil {
		fmt.Println("the entry is signed by", who)
	}
	return err
}
