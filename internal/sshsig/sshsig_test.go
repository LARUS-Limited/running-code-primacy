// Copyright Lu Heng (卢恒), heng.lu
// SPDX-License-Identifier: Apache-2.0

package sshsig

import (
	"os"
	"strings"
	"testing"
)

func read(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The signatures in testdata were made by OpenSSH's ssh-keygen -Y sign.
func TestOpenSSH(t *testing.T) {
	signers, err := ReadSigners("testdata/signers")
	if err != nil || len(signers) != 3 {
		t.Fatal(err, signers)
	}
	msg := read(t, "message")
	for _, name := range []string{"ed25519", "ecdsa", "rsa"} {
		s, err := Verify(msg, read(t, name+".sig"), "state-log", signers)
		if err != nil || s.Name != name || s.Comment != name+" test key" {
			t.Errorf("%s: %v %v", name, s, err)
		}
		if _, err := Verify(append(msg, ' '), read(t, name+".sig"), "state-log", signers); err == nil {
			t.Errorf("%s: another message was accepted", name)
		}
		if _, err := Verify(msg, read(t, name+".sig"), "state-witness", signers); err == nil {
			t.Errorf("%s: another namespace was accepted", name)
		}
	}
	if _, err := Verify(msg, read(t, "stranger.sig"), "state-log", signers); err == nil || !strings.Contains(err.Error(), "not listed") {
		t.Errorf("stranger: %v", err)
	}
	if _, err := Verify(msg, []byte("no signature"), "state-log", signers); err == nil {
		t.Error("garbage was accepted")
	}
}
