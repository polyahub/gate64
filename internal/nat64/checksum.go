// Copyright 2026 polyahub
// SPDX-License-Identifier: Apache-2.0

package nat64

import (
	"encoding/binary"
	"net/netip"
)

// sum adds the big-endian 16-bit words of b to the partial one's complement
// sum s. A trailing odd byte is padded with zero.
func sum(b []byte, s uint64) uint64 {
	n := len(b)
	i := 0
	for ; i+8 <= n; i += 8 {
		s += uint64(binary.BigEndian.Uint16(b[i:])) +
			uint64(binary.BigEndian.Uint16(b[i+2:])) +
			uint64(binary.BigEndian.Uint16(b[i+4:])) +
			uint64(binary.BigEndian.Uint16(b[i+6:]))
	}
	for ; i+2 <= n; i += 2 {
		s += uint64(binary.BigEndian.Uint16(b[i:]))
	}
	if i < n {
		s += uint64(b[i]) << 8
	}
	return s
}

// fold folds a partial sum into 16 bits with end-around carry.
func fold(s uint64) uint16 {
	for s > 0xffff {
		s = (s >> 16) + (s & 0xffff)
	}
	return uint16(s)
}

// checksum returns the Internet checksum (RFC 1071) of b, starting from the
// partial sum s (for instance a pseudo-header sum).
func checksum(b []byte, s uint64) uint16 {
	return ^fold(sum(b, s))
}

// adjust incrementally updates checksum c for covered data whose partial sum
// changed from oldSum to newSum (RFC 1624, equation 3).
func adjust(c uint16, oldSum, newSum uint64) uint16 {
	s := uint64(^c) + uint64(^fold(oldSum)) + uint64(fold(newSum))
	return ^fold(s)
}

func sumAddr(a netip.Addr) uint64 {
	if a.Is4() {
		b := a.As4()
		return sum(b[:], 0)
	}
	b := a.As16()
	return sum(b[:], 0)
}

// pseudo6 returns the partial sum of an IPv6 pseudo-header (RFC 8200
// section 8.1).
func pseudo6(src, dst netip.Addr, length int, proto uint8) uint64 {
	return sumAddr(src) + sumAddr(dst) + uint64(length>>16) + uint64(length&0xffff) + uint64(proto)
}
