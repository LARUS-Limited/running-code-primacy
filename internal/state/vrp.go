// Copyright Lu Heng (卢恒), heng.lu
// SPDX-License-Identifier: Apache-2.0

package state

import (
	"bufio"
	"bytes"
	"cmp"
	"encoding/asn1"
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"runningcode/internal/merkle"
)

// VRP is a validated ROA payload with the trust anchor it came from.
type VRP struct {
	TA     string
	Prefix netip.Prefix
	MaxLen int
	ASN    uint32
}

// Line is the canonical text of a VRP: trust anchor, prefix, maximum length, AS number.
func (v VRP) Line() string {
	return v.TA + "|" + v.Prefix.String() + "|" + strconv.Itoa(v.MaxLen) + "|" + strconv.FormatUint(uint64(v.ASN), 10)
}

// ParseVRP reads a canonical line back.
func ParseVRP(line string) (VRP, error) {
	f := strings.Split(line, "|")
	if len(f) != 4 {
		return VRP{}, fmt.Errorf("VRP line has %d fields: %q", len(f), line)
	}
	p, e1 := netip.ParsePrefix(f[1])
	m, e2 := strconv.Atoi(f[2])
	a, e3 := strconv.ParseUint(f[3], 10, 32)
	if e1 != nil || e2 != nil || e3 != nil {
		return VRP{}, fmt.Errorf("bad VRP line %q", line)
	}
	return VRP{f[0], p, m, uint32(a)}, nil
}

// Validated is what a validator wrote.
type Validated struct {
	Lines   map[string][]string // canonical lines by registry, sorted and unique
	Expires map[string][]int64  // when each line lapses unless it is signed again; nil if the validator does not say
	At      time.Time           // the instant of validation
	Skipped map[string]int      // VRPs of trust anchors outside the five registries
}

type jsonASN uint32

func (a *jsonASN) UnmarshalJSON(b []byte) error { // 13335 or "AS13335"
	n, err := strconv.ParseUint(strings.TrimPrefix(strings.Trim(string(b), `"`), "AS"), 10, 32)
	*a = jsonASN(n)
	return err
}

// about is what a validator says about its output.
type about struct {
	at     time.Time // zero if it does not say
	digest string    // rpki-client's own CCRDigest, in base64; empty from other validators
}

// decode walks the JSON that rpki-client (-j), Routinator (vrps -f json) or
// StayRTR (its export) writes, or a CSV.
func decode(data []byte, each func(v VRP, expires int64)) (at about, err error) {
	put := func(v VRP, expires int64) error {
		if v.Prefix != v.Prefix.Masked() || v.MaxLen < v.Prefix.Bits() || v.MaxLen > v.Prefix.Addr().BitLen() {
			return fmt.Errorf("impossible VRP %v maxLength %d", v.Prefix, v.MaxLen)
		}
		if v.TA == "ripe" {
			v.TA = "ripencc"
		}
		each(v, expires)
		return nil
	}
	if text := bytes.TrimSpace(data); len(text) > 0 && text[0] != '{' {
		return at, decodeCSV(text, put)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return at, errors.New("validator output is not a JSON object")
	}
	found := false
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return at, err
		}
		switch key {
		case "metadata":
			var m struct {
				Buildtime, GeneratedTime string
				Digest                   string `json:"ccr_vrps_hash"`
			}
			if err := dec.Decode(&m); err != nil {
				return at, err
			}
			at.digest = m.Digest
			if t, err := time.Parse(time.RFC3339, cmp.Or(m.Buildtime, m.GeneratedTime)); err == nil {
				at.at = t
			}
		case "roas":
			found = true
			if _, err := dec.Token(); err != nil { // [
				return at, err
			}
			for dec.More() {
				var r struct {
					ASN       jsonASN
					Prefix    netip.Prefix
					MaxLength int
					TA        string
					Expires   int64
				}
				if err := dec.Decode(&r); err != nil {
					return at, err
				}
				if err := put(VRP{r.TA, r.Prefix, r.MaxLength, uint32(r.ASN)}, r.Expires); err != nil {
					return at, err
				}
			}
			if _, err := dec.Token(); err != nil { // ]
				return at, err
			}
		default:
			var skip json.RawMessage
			if err := dec.Decode(&skip); err != nil {
				return at, err
			}
		}
	}
	if _, err := dec.Token(); err != nil {
		return at, err
	}
	if !found {
		return at, errors.New(`validator output has no "roas"`)
	}
	return at, nil
}

// decodeCSV reads the CSV of the same validators, and the roas.csv that the
// RIPE NCC archives for every day (https://ftp.ripe.net/rpki/). The columns go by
// their names; only rpki-client and Routinator write the trust anchor.
func decodeCSV(text []byte, put func(VRP, int64) error) error {
	rows := csv.NewReader(bytes.NewReader(text))
	head, err := rows.Read()
	if err != nil {
		return err
	}
	asn, prefix, length, ta := slices.Index(head, "ASN"), slices.Index(head, "IP Prefix"), slices.Index(head, "Max Length"), slices.Index(head, "Trust Anchor")
	if min(asn, prefix, length) < 0 {
		return errors.New("neither JSON with VRPs nor a CSV with the columns ASN, IP Prefix and Max Length")
	}
	for {
		f, err := rows.Read()
		if err == io.EOF {
			return nil
		} else if err != nil {
			return err
		}
		p, e1 := netip.ParsePrefix(f[prefix])
		a, e2 := strconv.ParseUint(strings.TrimPrefix(f[asn], "AS"), 10, 32)
		v := VRP{Prefix: p, MaxLen: p.Bits(), ASN: uint32(a)}
		var e3 error
		if f[length] != "" { // a ROA without one allows the prefix alone
			v.MaxLen, e3 = strconv.Atoi(f[length])
		}
		if ta >= 0 {
			v.TA = f[ta]
		}
		if err := errors.Join(e1, e2, e3); err != nil {
			return err
		}
		if err := put(v, 0); err != nil {
			return err
		}
	}
}

// ParseVRPs reads every VRP a validator wrote, whatever its trust anchor.
func ParseVRPs(data []byte) (out []VRP, err error) {
	_, err = decode(data, func(v VRP, _ int64) { out = append(out, v) })
	return out, err
}

// WriteVRPs writes VRPs as JSON that StayRTR and other RTR servers take as a cache.
func WriteVRPs(w io.Writer, vrps []VRP, at time.Time) error {
	b := bufio.NewWriterSize(w, 1<<20)
	fmt.Fprintf(b, "{\"metadata\":{\"buildtime\":%q,\"vrps\":%d},\n\"roas\":[", at.UTC().Format(time.RFC3339), len(vrps))
	for i, v := range vrps {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(b, "\n{\"asn\":%d,\"prefix\":%q,\"maxLength\":%d,\"ta\":%q}", v.ASN, v.Prefix, v.MaxLen, v.TA)
	}
	b.WriteString("\n]}\n")
	return b.Flush()
}

// ParseValidated sorts a validator's VRPs into the five registries' components. If
// the validator is rpki-client, its own digest has to come out of them.
func ParseValidated(data []byte) (*Validated, error) {
	type item struct {
		line    string
		expires int64
	}
	var (
		items    = map[string][]item{}
		out      = &Validated{Lines: map[string][]string{}, Expires: map[string][]int64{}, Skipped: map[string]int{}}
		noExpiry bool
		all      []VRP
	)
	from, err := decode(data, func(v VRP, expires int64) {
		all = append(all, v)
		if !slices.Contains(Registries, v.TA) {
			out.Skipped[v.TA]++
			return
		}
		noExpiry = noExpiry || expires == 0
		items[v.TA] = append(items[v.TA], item{v.Line(), expires})
	})
	if err != nil {
		return nil, err
	}
	if out.At = from.at; out.At.IsZero() {
		return nil, errors.New("validator output does not say when it was made")
	}
	if from.digest != "" {
		d, err := CCRDigest(all)
		if err != nil {
			return nil, err
		}
		if got := base64.StdEncoding.EncodeToString(d[:]); got != from.digest {
			return nil, fmt.Errorf("these are not the VRPs that rpki-client wrote: their digest is %s, it says %s", got, from.digest)
		}
	}
	for ta, list := range items {
		// The same VRP can come from several ROAs: it lapses with the last of them.
		slices.SortFunc(list, func(a, b item) int { return cmp.Or(strings.Compare(a.line, b.line), cmp.Compare(b.expires, a.expires)) })
		list = slices.CompactFunc(list, func(a, b item) bool { return a.line == b.line })
		for _, i := range list {
			out.Lines[ta] = append(out.Lines[ta], i.line)
			out.Expires[ta] = append(out.Expires[ta], i.expires)
		}
	}
	if noExpiry {
		out.Expires = nil
	}
	return out, nil
}

// CCRDigest is the hash of the ROAPayloadState of draft-ietf-sidrops-rpki-ccr
// over all VRPs. rpki-client prints the same value ("CCR ROA payloads hash"),
// so anyone who runs a validator can compare it without this program.
func CCRDigest(vrps []VRP) (merkle.Hash, error) {
	type address struct {
		Address asn1.BitString
		MaxLen  int `asn1:"optional,default:-1"`
	}
	type family struct {
		AFI       []byte
		Addresses []address
	}
	type payloads struct {
		ASN    int64
		Blocks []family
	}
	list := slices.Clone(vrps)
	afi := func(v VRP) int {
		if v.Prefix.Addr().Is4() {
			return 1
		}
		return 2
	}
	order := func(a, b VRP) int {
		return cmp.Or(cmp.Compare(a.ASN, b.ASN), cmp.Compare(afi(a), afi(b)), a.Prefix.Addr().Compare(b.Prefix.Addr()),
			cmp.Compare(a.Prefix.Bits(), b.Prefix.Bits()), cmp.Compare(a.MaxLen, b.MaxLen))
	}
	slices.SortFunc(list, order)
	list = slices.CompactFunc(list, func(a, b VRP) bool { return order(a, b) == 0 }) // one VRP under two trust anchors counts once
	var sets []payloads
	for i, v := range list {
		if i == 0 || list[i-1].ASN != v.ASN {
			sets = append(sets, payloads{ASN: int64(v.ASN)})
		}
		s := &sets[len(sets)-1]
		if n := len(s.Blocks); n == 0 || int(s.Blocks[n-1].AFI[1]) != afi(v) {
			s.Blocks = append(s.Blocks, family{AFI: []byte{0, byte(afi(v))}})
		}
		b := &s.Blocks[len(s.Blocks)-1]
		bits := v.Prefix.Bits()
		a := address{asn1.BitString{Bytes: v.Prefix.Addr().AsSlice()[:(bits+7)/8], BitLength: bits}, v.MaxLen}
		if v.MaxLen == bits {
			a.MaxLen = -1 // left out when it equals the prefix length
		}
		b.Addresses = append(b.Addresses, a)
	}
	der, err := asn1.Marshal(sets)
	return merkle.Sum(der), err
}
