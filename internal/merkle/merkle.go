// Copyright Lu Heng (卢恒), heng.lu
// SPDX-License-Identifier: Apache-2.0

// Package merkle is the Merkle tree of RFC 6962 section 2.1 over text lines.
package merkle

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"strings"
)

// Hash is a SHA-256 digest.
type Hash [sha256.Size]byte

// String returns the digest as "sha256:<hex>".
func (h Hash) String() string { return "sha256:" + hex.EncodeToString(h[:]) }

// ParseHash reads the form String writes.
func ParseHash(s string) (Hash, error) {
	var h Hash
	x, ok := strings.CutPrefix(s, "sha256:")
	if !ok || len(x) != 2*len(h) || strings.ToLower(x) != x {
		return h, errors.New("not a sha256:<hex> digest: " + s)
	}
	_, err := hex.Decode(h[:], []byte(x))
	return h, err
}

// Sum is the plain SHA-256 of data.
func Sum(data []byte) Hash { return sha256.Sum256(data) }

// Leaf hashes one line: SHA-256(0x00 || line).
func Leaf(line string) (h Hash) {
	d := sha256.New()
	d.Write([]byte{0})
	io.WriteString(d, line)
	d.Sum(h[:0])
	return h
}

// node hashes an interior node: SHA-256(0x01 || left || right).
func node(l, r Hash) Hash {
	var b [1 + 2*sha256.Size]byte
	b[0] = 1
	copy(b[1:], l[:])
	copy(b[1+sha256.Size:], r[:])
	return sha256.Sum256(b[:])
}

// Tree keeps every level of the tree, so that many proofs cost one pass.
type Tree struct{ levels [][]Hash }

// New builds the tree over the lines in the order given.
func New(lines []string) *Tree {
	level := make([]Hash, len(lines))
	for i, l := range lines {
		level[i] = Leaf(l)
	}
	t := &Tree{levels: [][]Hash{level}}
	for len(level) > 1 {
		next := make([]Hash, 0, (len(level)+1)/2)
		for i := 0; i+1 < len(level); i += 2 {
			next = append(next, node(level[i], level[i+1]))
		}
		if len(level)%2 == 1 { // an odd last node moves up unchanged
			next = append(next, level[len(level)-1])
		}
		level = next
		t.levels = append(t.levels, level)
	}
	return t
}

// Root is the Merkle Tree Hash. The root of no lines is SHA-256 of nothing.
func (t *Tree) Root() Hash {
	top := t.levels[len(t.levels)-1]
	if len(top) == 0 {
		return sha256.Sum256(nil)
	}
	return top[0]
}

// Root is New(lines).Root().
func Root(lines []string) Hash { return New(lines).Root() }

// Prove returns the audit path of the leaf at index i.
func (t *Tree) Prove(i int) []Hash {
	path := []Hash{}
	for _, level := range t.levels[:len(t.levels)-1] {
		if sib := i ^ 1; sib < len(level) {
			path = append(path, level[sib])
		}
		i /= 2
	}
	return path
}

// Verify checks an audit path with the algorithm of RFC 9162 section 2.1.3.2.
func Verify(line string, index, size int, path []Hash, root Hash) bool {
	if index < 0 || index >= size {
		return false
	}
	fn, sn, r := index, size-1, Leaf(line)
	for _, p := range path {
		if sn == 0 {
			return false
		}
		if fn&1 == 1 || fn == sn {
			r = node(p, r)
			for fn&1 == 0 && fn != 0 {
				fn, sn = fn>>1, sn>>1
			}
		} else {
			r = node(r, p)
		}
		fn, sn = fn>>1, sn>>1
	}
	return sn == 0 && r == root
}
