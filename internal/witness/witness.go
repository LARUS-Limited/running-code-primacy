// Copyright Lu Heng (卢恒), heng.lu
// SPDX-License-Identifier: Apache-2.0

// Package witness counts who has recomputed a state root on their own machine.
//
// WITNESSES lists the keys, in the allowed_signers format of ssh-keygen. For each
// day, statements/<date>/<name> is that network's statement and <name>.sig its
// signature. The count is a fact anyone can check, not a claim.
package witness

import (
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
	"runningcode/internal/sshsig"
)

const (
	// Header is the first line of a statement.
	Header = "number-resource state witness v1"
	// Namespace is what a statement is signed for (ssh-keygen -n).
	Namespace = "state-witness"
	// Self starts the names of the project's own machines. They never count as outside.
	Self = "self-"
)

// Statement says: I computed this root for this day on my own machine.
type Statement struct {
	Date  string
	Root  merkle.Hash
	Name  string // the name in WITNESSES
	Basis string // where the input files came from
}

var name = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]*$`)

// Text is the statement as it is signed.
func (s Statement) Text() []byte {
	return fmt.Appendf(nil, "%s\ndate: %s\nroot: %s\nwitness: %s\nbasis: %s\n", Header, s.Date, s.Root, s.Name, s.Basis)
}

// Parse reads a statement.
func Parse(data []byte) (Statement, error) {
	var s Statement
	f := map[string]string{}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	for _, l := range lines[1:] {
		k, v, _ := strings.Cut(l, ": ")
		f[k] = v
	}
	root, err := merkle.ParseHash(f["root"])
	if err != nil {
		return s, err
	}
	s = Statement{f["date"], root, f["witness"], f["basis"]}
	if err := s.Check(); err != nil {
		return s, err
	}
	if string(s.Text()) != string(data) {
		return s, errors.New("not a witness statement of version 1")
	}
	return s, nil
}

// Check reports what is wrong with a statement's fields.
func (s Statement) Check() error {
	if _, err := time.Parse(time.DateOnly, s.Date); err != nil {
		return err
	}
	if !name.MatchString(s.Name) {
		return fmt.Errorf("the name %q must be lower-case letters, digits, dots and dashes, such as as64500", s.Name)
	}
	if s.Basis == "" || strings.ContainsAny(s.Basis, "\r\n") {
		return errors.New("the basis must be one line that says where the input files came from")
	}
	return nil
}

// Witness is a statement whose signature was checked.
type Witness struct {
	Statement
	Network string // the comment of the key in WITNESSES
	Err     error
}

// Outside reports whether the witness is someone else than the project.
func (w Witness) Outside() bool { return !strings.HasPrefix(w.Name, Self) }

// Day checks every statement in dir (statements/<date>) against the day's root.
func Day(dir, date string, root merkle.Hash, signers []sshsig.Signer) ([]Witness, error) {
	files, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []Witness
	for _, f := range files {
		if strings.HasSuffix(f.Name(), ".sig") || strings.HasPrefix(f.Name(), ".") {
			continue // signatures, and what desktops leave behind (.DS_Store, ._name)
		}
		w := Witness{Statement: Statement{Name: f.Name()}}
		w.Err = func() error {
			data, err := os.ReadFile(filepath.Join(dir, f.Name()))
			if err != nil {
				return err
			}
			sig, err := os.ReadFile(filepath.Join(dir, f.Name()+".sig"))
			if err != nil {
				return err
			}
			s, err := Parse(data)
			if err != nil {
				return err
			}
			if s.Name != f.Name() || s.Date != date {
				return fmt.Errorf("the statement is by %s for %s", s.Name, s.Date)
			}
			w.Statement = s
			// The key must be the one listed under this very name.
			own := slices.DeleteFunc(slices.Clone(signers), func(x sshsig.Signer) bool { return x.Name != s.Name })
			key, err := sshsig.Verify(data, sig, Namespace, own)
			if err != nil {
				return err
			}
			w.Network = key.Comment
			if s.Root != root {
				return fmt.Errorf("computed another root: %s", s.Root)
			}
			return nil
		}()
		out = append(out, w)
	}
	return out, nil
}
