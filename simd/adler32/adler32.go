// The portable implementation and the hash.Hash32 digest type are derived
// from src/hash/adler32/adler32.go in Go 1.26.11[1], and distributed under
// Go's licence[2], reproduced here:
//
// Copyright 2009 The Go Authors.
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions are
// met:
//
//    * Redistributions of source code must retain the above copyright
// notice, this list of conditions and the following disclaimer.
//    * Redistributions in binary form must reproduce the above
// copyright notice, this list of conditions and the following disclaimer
// in the documentation and/or other materials provided with the
// distribution.
//    * Neither the name of Google LLC nor the names of its
// contributors may be used to endorse or promote products derived from
// this software without specific prior written permission.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
// "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
// LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
// A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
// OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
// SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
// LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
// DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
// THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
// (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
// OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
//
// [1]: https://github.com/golang/go/blob/go1.26.11/src/hash/adler32/adler32.go
// [2]: https://github.com/golang/go/blob/go1.26.11/LICENSE

// Package adler32 implements the Adler-32 checksum defined in RFC 1950,
// using SIMD instructions where the CPU supports them.
//
// The results are identical to the standard library's hash/adler32. The
// checksum is computed with vectorised kernels on amd64 with AVX2 and on
// arm64 with NEON. Other platforms, amd64 CPUs without AVX2 and builds
// using the purego tag use a portable Go implementation.
package adler32

import (
	"encoding/binary"
	"errors"
	"hash"
)

const (
	// Size is the size of an Adler-32 checksum in bytes.
	Size = 4

	// mod is the largest prime smaller than 65536.
	mod = 65521

	// nmax is the largest n such that 255n(n+1)/2 + (n+1)(mod-1) <= 2^32-1.
	// It bounds how many bytes can be summed before the 32-bit
	// accumulators must be reduced modulo mod.
	nmax = 5552

	// blockSize is the number of bytes SIMD kernels consume per iteration.
	blockSize = 64

	// chunkSize is the largest multiple of blockSize that does not exceed
	// nmax. Each call into a SIMD kernel covers at most chunkSize bytes.
	chunkSize = nmax / blockSize * blockSize

	// halfBits is the width of each of the two 16-bit sums packed into a
	// checksum. The low half holds a and the high half holds b.
	halfBits = 16
	halfMask = 1<<halfBits - 1
)

// Checksum returns the Adler-32 checksum of p.
func Checksum(p []byte) uint32 {
	return update(1, p)
}

// Update returns the result of adding the bytes in p to the Adler-32
// checksum adler. The initial checksum of empty input is 1.
func Update(adler uint32, p []byte) uint32 {
	return update(adler, p)
}

// New returns a new hash.Hash32 computing the Adler-32 checksum. Like the
// one returned by hash/adler32, it also implements
// [encoding.BinaryAppender], [encoding.BinaryMarshaler],
// [encoding.BinaryUnmarshaler] and [hash.Cloner], using the same state
// format so that either package can restore state saved by the other.
func New() hash.Hash32 {
	d := digest(1)

	return &d
}

type digest uint32

func (d *digest) Reset() { *d = 1 }

func (d *digest) Size() int { return Size }

func (d *digest) BlockSize() int { return Size }

func (d *digest) Write(p []byte) (int, error) {
	*d = digest(update(uint32(*d), p))

	return len(p), nil
}

func (d *digest) Sum32() uint32 { return uint32(*d) }

func (d *digest) Sum(in []byte) []byte {
	return binary.BigEndian.AppendUint32(in, uint32(*d))
}

// magic identifies marshaled state, matching hash/adler32.
const (
	magic         = "adl\x01"
	marshaledSize = len(magic) + Size
)

var (
	errStateIdentifier = errors.New("adler32: invalid hash state identifier")
	errStateSize       = errors.New("adler32: invalid hash state size")
)

func (d *digest) AppendBinary(dst []byte) ([]byte, error) {
	dst = append(dst, magic...)

	return binary.BigEndian.AppendUint32(dst, uint32(*d)), nil
}

func (d *digest) MarshalBinary() ([]byte, error) {
	return d.AppendBinary(make([]byte, 0, marshaledSize))
}

func (d *digest) UnmarshalBinary(state []byte) error {
	if len(state) < len(magic) || string(state[:len(magic)]) != magic {
		return errStateIdentifier
	}

	if len(state) != marshaledSize {
		return errStateSize
	}

	*d = digest(binary.BigEndian.Uint32(state[len(magic):]))

	return nil
}

func (d *digest) Clone() (hash.Cloner, error) {
	clone := *d

	return &clone, nil
}

// updateGeneric is the portable implementation of Update. It also handles
// the tails that are too short for the SIMD kernels.
func updateGeneric(adler uint32, p []byte) uint32 {
	sum1, sum2 := adler&halfMask, adler>>halfBits

	for len(p) > 0 {
		chunk := p[:min(len(p), nmax)]
		p = p[len(chunk):]

		for len(chunk) >= 4 {
			sum1 += uint32(chunk[0])
			sum2 += sum1
			sum1 += uint32(chunk[1])
			sum2 += sum1
			sum1 += uint32(chunk[2])
			sum2 += sum1
			sum1 += uint32(chunk[3])
			sum2 += sum1
			chunk = chunk[4:]
		}

		for _, x := range chunk {
			sum1 += uint32(x)
			sum2 += sum1
		}

		sum1 %= mod
		sum2 %= mod
	}

	return sum2<<halfBits | sum1
}
