// Copyright Lu Heng (卢恒), heng.lu
// SPDX-License-Identifier: Apache-2.0

package merkle

import (
	"encoding/hex"
	"fmt"
	"testing"
)

// The reference vectors of the Certificate Transparency implementations.
func TestReferenceRoots(t *testing.T) {
	leaves := []string{"", "00", "10", "2021", "3031", "40414243", "5051525354555657", "606162636465666768696a6b6c6d6e6f"}
	roots := []string{
		"6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
		"fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
		"aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
		"d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
		"4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
		"76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
		"ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
		"5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
	}
	var lines []string
	for i, l := range leaves {
		b, _ := hex.DecodeString(l)
		lines = append(lines, string(b))
		if got := Root(lines).String(); got != "sha256:"+roots[i] {
			t.Errorf("root of %d leaves = %s, want %s", i+1, got, roots[i])
		}
	}
	if got := Root(nil).String(); got != "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" {
		t.Errorf("empty root = %s", got)
	}
}

func TestProofs(t *testing.T) {
	for n := 1; n <= 70; n++ {
		var lines []string
		for i := range n {
			lines = append(lines, fmt.Sprintf("line %d", i))
		}
		tree := New(lines)
		root := tree.Root()
		for i := range n {
			path := tree.Prove(i)
			if !Verify(lines[i], i, n, path, root) {
				t.Fatalf("n=%d i=%d: valid proof refused", n, i)
			}
			if Verify(lines[i]+"x", i, n, path, root) {
				t.Fatalf("n=%d i=%d: altered line accepted", n, i)
			}
			if n > 1 && Verify(lines[i], (i+1)%n, n, path, root) {
				t.Fatalf("n=%d i=%d: wrong index accepted", n, i)
			}
			if len(path) > 0 && Verify(lines[i], i, n, path[1:], root) {
				t.Fatalf("n=%d i=%d: short path accepted", n, i)
			}
		}
	}
}

func TestParseHash(t *testing.T) {
	h := Leaf("x")
	if got, err := ParseHash(h.String()); err != nil || got != h {
		t.Fatalf("round trip: %v %v", got, err)
	}
	for _, bad := range []string{"", "sha256:", "sha256:zz", h.String()[7:], "sha256:" + h.String()[7:69]} {
		if _, err := ParseHash(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
