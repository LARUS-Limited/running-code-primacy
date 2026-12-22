// Copyright Lu Heng (卢恒), heng.lu
// SPDX-License-Identifier: Apache-2.0

package state

import (
	"encoding/binary"
	"math/bits"
	"net/netip"
)

// num is an AS number, an IPv4 address or an IPv6 address as a 128-bit integer.
type num struct{ hi, lo uint64 }

func numOf(a netip.Addr) num {
	if a.Is4() {
		b := a.As4()
		return num{0, uint64(binary.BigEndian.Uint32(b[:]))}
	}
	b := a.As16()
	return num{binary.BigEndian.Uint64(b[:8]), binary.BigEndian.Uint64(b[8:])}
}

func (n num) addr(v4 bool) netip.Addr {
	if v4 {
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], uint32(n.lo))
		return netip.AddrFrom4(b)
	}
	var b [16]byte
	binary.BigEndian.PutUint64(b[:8], n.hi)
	binary.BigEndian.PutUint64(b[8:], n.lo)
	return netip.AddrFrom16(b)
}

func (n num) less(m num) bool { return n.hi < m.hi || n.hi == m.hi && n.lo < m.lo }

func (n num) next() num {
	lo, c := bits.Add64(n.lo, 1, 0)
	return num{n.hi + c, lo}
}

func (n num) prev() num {
	lo, b := bits.Sub64(n.lo, 1, 0)
	return num{n.hi - b, lo}
}

// lastOf returns the last address of the IPv6 prefix of the given length at n.
func (n num) lastOf(length int) num {
	host := 128 - length
	switch {
	case host >= 128:
		return num{^uint64(0), ^uint64(0)}
	case host >= 64:
		return num{n.hi | (1<<(host-64) - 1), ^uint64(0)}
	default:
		return num{n.hi, n.lo | (1<<host - 1)}
	}
}

// trailingZeros counts the zero bits at the end of n, in a word of width bits.
func (n num) trailingZeros(width int) int {
	z := bits.TrailingZeros64(n.lo)
	if n.lo == 0 {
		z = 64 + bits.TrailingZeros64(n.hi)
	}
	return min(z, width)
}

// Prefixes splits the inclusive range lo..hi into the fewest CIDR prefixes.
func prefixes(lo, hi num, v4 bool) []netip.Prefix {
	width := 128
	if v4 {
		width = 32
	}
	var out []netip.Prefix
	for {
		z := lo.trailingZeros(width)
		last := lo
		for ; ; z-- { // the largest aligned block that still ends inside the range
			if v4 {
				last = num{0, lo.lo + (1<<z - 1)}
			} else {
				last = lo.lastOf(128 - z)
			}
			if !hi.less(last) {
				break
			}
		}
		out = append(out, netip.PrefixFrom(lo.addr(v4), width-z))
		if last == hi {
			return out
		}
		lo = last.next()
	}
}
