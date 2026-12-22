// Copyright Lu Heng (卢恒), heng.lu
// SPDX-License-Identifier: Apache-2.0

// Package sshsig checks the signatures that "ssh-keygen -Y sign" makes
// (PROTOCOL.sshsig in OpenSSH). This program only verifies: whoever signs uses
// their own ssh-keygen, and no private key ever comes near it.
package sshsig

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/pem"
	"errors"
	"fmt"
	"hash"
	"os"
	"strings"

	"golang.org/x/crypto/ssh"
)

const magic = "SSHSIG"

// Signer is a line of an allowed_signers file.
type Signer struct {
	Name    string
	Comment string
	key     ssh.PublicKey
}

// ReadSigners reads a file in the allowed_signers format of ssh-keygen(1).
func ReadSigners(path string) ([]Signer, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []Signer
	for n, l := range strings.Split(string(data), "\n") {
		l = strings.TrimSpace(l)
		if l == "" || l[0] == '#' {
			continue
		}
		name, rest, _ := strings.Cut(l, " ")
		key, comment, _, _, err := ssh.ParseAuthorizedKey([]byte(rest))
		if err != nil {
			return nil, fmt.Errorf("%s line %d: %w", path, n+1, err)
		}
		out = append(out, Signer{name, comment, key})
	}
	return out, nil
}

// Verify checks an armored signature over message in the namespace, and returns
// the signer whose key made it.
func Verify(message, armored []byte, namespace string, signers []Signer) (*Signer, error) {
	block, _ := pem.Decode(armored)
	if block == nil || block.Type != "SSH SIGNATURE" {
		return nil, errors.New("not an SSH signature")
	}
	raw, ok := bytes.CutPrefix(block.Bytes, []byte(magic))
	var sig struct {
		Version   uint32
		PublicKey []byte
		Namespace string
		Reserved  string
		Hash      string
		Signature []byte
	}
	if !ok || ssh.Unmarshal(raw, &sig) != nil || sig.Version != 1 {
		return nil, errors.New("not an SSH signature of version 1")
	}
	if sig.Namespace != namespace {
		return nil, fmt.Errorf("the signature is for namespace %q, not %q", sig.Namespace, namespace)
	}
	var h hash.Hash
	switch sig.Hash {
	case "sha512":
		h = sha512.New()
	case "sha256":
		h = sha256.New()
	default:
		return nil, fmt.Errorf("unknown hash %q", sig.Hash)
	}
	h.Write(message)
	signed := append([]byte(magic), ssh.Marshal(struct{ Namespace, Reserved, Hash, Digest string }{
		sig.Namespace, sig.Reserved, sig.Hash, string(h.Sum(nil))})...)
	key, err := ssh.ParsePublicKey(sig.PublicKey)
	if err != nil {
		return nil, err
	}
	var s ssh.Signature
	if err := ssh.Unmarshal(sig.Signature, &s); err != nil {
		return nil, err
	}
	if s.Format == ssh.KeyAlgoRSA {
		return nil, errors.New("RSA with SHA-1 is not accepted")
	}
	if err := key.Verify(signed, &s); err != nil {
		return nil, fmt.Errorf("the signature does not fit the content: %w", err)
	}
	for i := range signers {
		if bytes.Equal(signers[i].key.Marshal(), sig.PublicKey) {
			return &signers[i], nil
		}
	}
	return nil, fmt.Errorf("a good signature by a key that is not listed: %s", ssh.FingerprintSHA256(key))
}
