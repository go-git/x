// The Huffman decode table construction in this file is derived from libdeflate
// (https://github.com/ebiggers/libdeflate), lib/deflate_decompress.c and
// lib/decompress_template.h at commit
// d168ceba9e89e6db03f463dfb0b05e1cf5dd2cf3, which carry this notice:
//
// Copyright 2016 Eric Biggers
// Copyright 2024 Google LLC
//
// Permission is hereby granted, free of charge, to any person
// obtaining a copy of this software and associated documentation files
// (the "Software"), to deal in the Software without restriction,
// including without limitation the rights to use, copy, modify, merge,
// publish, distribute, sublicense, and/or sell copies of the Software,
// and to permit persons to whom the Software is furnished to do so,
// subject to the following conditions:
//
// The above copyright notice and this permission notice shall be
// included in all copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
// EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
// MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
// NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS
// BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN
// ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN
// CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

package inflate

import "math/bits"

const (
	maxCodeLen = 15

	// numLitlenSyms and numDistSyms are the alphabet sizes of the fixed
	// Huffman codes. Dynamic blocks may use at most maxDynLitlen and
	// maxDynDist of them.
	numLitlenSyms  = 288
	numDistSyms    = 32
	numPrecodeSyms = 19
	maxDynLitlen   = 286
	maxDynDist     = 30

	numLiterals = 256
	symEOB      = 256
	firstLength = 257

	litlenTableBits  = 10
	distTableBits    = 8
	precodeTableBits = 7

	// A table holds a main table of 1<<tableBits entries followed by its
	// subtables. Every codeword longer than tableBits opens at most one
	// subtable, and a subtable never holds more than
	// 1<<(maxCodeLen-tableBits) entries. That bounds the total size.
	litlenTableSize  = 1<<litlenTableBits + numLitlenSyms<<(maxCodeLen-litlenTableBits)
	distTableSize    = 1<<distTableBits + numDistSyms<<(maxCodeLen-distTableBits)
	precodeTableSize = 1 << precodeTableBits
)

// The fixed Huffman code of RFC 1951 section 3.2.6 gives literal/length
// symbols below fixedEnd8 8-bit codes, those below fixedEnd9 9-bit codes,
// those below fixedEnd7 7-bit codes and the rest 8-bit codes. Every
// distance symbol has a 5-bit code.
const (
	fixedEnd8   = 144
	fixedEnd9   = 256
	fixedEnd7   = 280
	fixedDist   = 5
	fixedLen7   = 7
	fixedLen8   = 8
	fixedLen9   = 9
	numLengths  = 29
	numDistance = 30
)

// A table entry packs everything the decoder needs for one lookup.
//
//	bits  0-7   codeword length to consume
//	bits  8-12  extra bits that follow the codeword, or subtable index bits
//	bit  13     end of block
//	bit  14     subtable pointer
//	bit  15     literal
//	bits 16-31  literal byte, base length or distance, or subtable start
//
// An entry with both the end of block and the subtable bits set marks an
// invalid symbol. The decoder only inspects it on the rare subtable path.
const (
	entryLenMask    = 0xff
	entryExtraShift = 8
	entryExtraMask  = 0x1f
	flagEOB         = 1 << 13
	flagSubtable    = 1 << 14
	flagLiteral     = 1 << 15
	flagInvalid     = flagEOB | flagSubtable
	entryValueShift = 16
)

// staticTables holds the read-only tables that every Decompressor shares.
// The symbol entries hold the decoded meaning of each symbol without its
// codeword length, which buildTable adds.
type staticTables struct {
	litlenSyms   [numLitlenSyms]uint32
	distSyms     [numDistSyms]uint32
	precodeSyms  [numPrecodeSyms]uint32
	fixedLitlen  [litlenTableSize]uint32
	fixedDist    [distTableSize]uint32
	precodeOrder [numPrecodeSyms]uint8
}

//nolint:gochecknoglobals // read-only decode tables, built once and shared by every Decompressor.
var static = newStaticTables()

func newStaticTables() *staticTables {
	tables := new(staticTables)

	// The order in which a dynamic block header lists the code lengths of
	// the precode.
	tables.precodeOrder = [numPrecodeSyms]uint8{16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15}

	tables.initSymbols()
	tables.initFixed()

	return tables
}

func (t *staticTables) initSymbols() {
	lengthBase := [numLengths]uint32{
		3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31,
		35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258,
	}
	lengthExtra := [numLengths]uint32{
		0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2,
		3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
	}
	distBase := [numDistance]uint32{
		1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193,
		257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
	}
	distExtra := [numDistance]uint32{
		0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6,
		7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13,
	}

	for sym := range uint32(numLiterals) {
		t.litlenSyms[sym] = flagLiteral | sym<<entryValueShift
	}

	t.litlenSyms[symEOB] = flagEOB

	for idx := range numLengths {
		t.litlenSyms[firstLength+idx] = lengthBase[idx]<<entryValueShift | lengthExtra[idx]<<entryExtraShift
	}

	for sym := firstLength + numLengths; sym < numLitlenSyms; sym++ {
		t.litlenSyms[sym] = flagInvalid
	}

	for idx := range numDistance {
		t.distSyms[idx] = distBase[idx]<<entryValueShift | distExtra[idx]<<entryExtraShift
	}

	for sym := numDistance; sym < numDistSyms; sym++ {
		t.distSyms[sym] = flagInvalid
	}

	for sym := range uint32(numPrecodeSyms) {
		t.precodeSyms[sym] = sym << entryValueShift
	}
}

func (t *staticTables) initFixed() {
	var (
		lens   [numLitlenSyms]uint8
		sorted [numLitlenSyms]uint16
	)

	for sym := range lens {
		lens[sym] = fixedLitlenLen(sym)
	}

	if !buildTable(t.fixedLitlen[:], lens[:], t.litlenSyms[:], litlenTableBits, sorted[:]) {
		panic("inflate: fixed literal/length table")
	}

	for sym := range numDistSyms {
		lens[sym] = fixedDist
	}

	if !buildTable(t.fixedDist[:], lens[:numDistSyms], t.distSyms[:], distTableBits, sorted[:]) {
		panic("inflate: fixed distance table")
	}
}

func fixedLitlenLen(sym int) uint8 {
	switch {
	case sym < fixedEnd8:
		return fixedLen8
	case sym < fixedEnd9:
		return fixedLen9
	case sym < fixedEnd7:
		return fixedLen7
	default:
		return fixedLen8
	}
}

// codeShape describes the codeword lengths of a Huffman code.
type codeShape struct {
	count      [maxCodeLen + 1]uint16
	minLen     uint
	maxLen     uint
	incomplete bool
}

// buildTable fills table with the canonical Huffman decode table for the
// codeword lengths in lens. syms gives each symbol's entry and sorted is
// scratch space of at least len(lens) entries.
//
// Codewords no longer than tableBits are written once at their smallest
// table size. The table is then doubled with copies until it reaches
// 1<<tableBits entries, so most writes are sequential copies rather than
// strided stores. Longer codewords go into subtables that follow the main
// table.
//
// It reports false for over-subscribed and incomplete codes, except for a
// code with no codewords and a code with a single one-bit codeword. Those
// two are accepted like compress/flate does, and their unused entries are
// left invalid.
func buildTable(table []uint32, lens []uint8, syms []uint32, tableBits uint, sorted []uint16) bool {
	shape, ok := measureCode(lens)
	if !ok {
		return false
	}

	if shape.maxLen == 0 {
		fillInvalid(table[:1<<tableBits])

		return true
	}

	sortSymbols(lens, &shape.count, sorted)

	next, code := fillMainTable(table, syms, sorted, &shape, tableBits)
	if shape.maxLen <= tableBits {
		return true
	}

	return fillSubtables(table, syms, sorted[next:], &shape, tableBits, code)
}

// measureCode counts the codewords of each length and checks that they
// form a code buildTable accepts.
func measureCode(lens []uint8) (codeShape, bool) {
	var shape codeShape

	shape.count = countLengths(lens)
	left := 1

	for codeLen := uint(1); codeLen <= maxCodeLen; codeLen++ {
		left <<= 1
		left -= int(shape.count[codeLen])

		if left < 0 {
			return shape, false
		}

		if shape.count[codeLen] != 0 {
			if shape.minLen == 0 {
				shape.minLen = codeLen
			}

			shape.maxLen = codeLen
		}
	}

	shape.incomplete = left > 0 && shape.maxLen != 0
	if shape.incomplete && (shape.maxLen != 1 || shape.count[1] != 1) {
		return shape, false
	}

	return shape, true
}

// sortSymbols writes the symbols with a codeword to sorted, ordered by
// codeword length and then by symbol, which is the order of their
// canonical codewords.
func sortSymbols(lens []uint8, count *[maxCodeLen + 1]uint16, sorted []uint16) {
	var offsets [maxCodeLen + 2]uint16
	for codeLen := 1; codeLen <= maxCodeLen; codeLen++ {
		offsets[codeLen+1] = offsets[codeLen] + count[codeLen]
	}

	for sym, codeLen := range lens {
		if codeLen != 0 {
			sorted[offsets[codeLen&maxCodeLen]] = uint16(sym)
			offsets[codeLen&maxCodeLen]++
		}
	}
}

// fillMainTable writes the codewords no longer than tableBits. It returns
// how many symbols it wrote and the first codeword of length tableBits+1.
func fillMainTable(table, syms []uint32, sorted []uint16, shape *codeShape, tableBits uint) (int, uint32) {
	curLen := min(shape.minLen, tableBits)
	size := uint32(1) << curLen

	if shape.incomplete {
		fillInvalid(table[:size])
	}

	next := 0
	code := uint32(0)

	for codeLen := shape.minLen; codeLen <= min(shape.maxLen, tableBits); codeLen++ {
		for curLen < codeLen {
			copy(table[size:2*size], table[:size])
			size <<= 1
			curLen++
		}

		for range shape.count[codeLen] {
			table[reverse(code, codeLen)] = syms[sorted[next]] | uint32(codeLen) //nolint:gosec // codeLen <= maxCodeLen.
			next++
			code++
		}

		code <<= 1
	}

	for curLen < tableBits {
		copy(table[size:2*size], table[:size])
		size <<= 1
		curLen++
	}

	// When every codeword is longer than tableBits, code is still 0, which
	// is also the first codeword of length minLen.
	return next, code
}

// fillSubtables writes the codewords longer than tableBits into subtables
// after the main table. sorted starts at the first such symbol and code
// is its codeword.
func fillSubtables(table, syms []uint32, sorted []uint16, shape *codeShape, tableBits uint, code uint32) bool {
	tableSize := uint32(1) << tableBits
	remaining := shape.count
	end := tableSize
	prefix := ^uint32(0)
	subStart, subBits := uint32(0), uint(0)
	next := 0

	for codeLen := max(tableBits+1, shape.minLen); codeLen <= shape.maxLen; codeLen++ {
		for range shape.count[codeLen] {
			rev := reverse(code, codeLen)

			if p := rev & (tableSize - 1); p != prefix {
				prefix = p
				subStart = end
				subBits = subtableBits(&remaining, codeLen, tableBits)

				end += 1 << subBits
				if int(end) > len(table) {
					return false
				}

				table[prefix] = flagSubtable | subStart<<entryValueShift |
					uint32(subBits)<<entryExtraShift | uint32(tableBits) //nolint:gosec // both are at most maxCodeLen.
			}

			entry := syms[sorted[next]] | uint32(codeLen-tableBits) //nolint:gosec // codeLen <= maxCodeLen.
			stride := uint32(1) << (codeLen - tableBits)

			for idx := rev >> tableBits; idx < 1<<subBits; idx += stride {
				table[subStart+idx] = entry
			}

			remaining[codeLen]--
			next++
			code++
		}

		code <<= 1
	}

	return true
}

// subtableBits returns the index bits of the subtable that starts with a
// codeword of length codeLen. The subtable must hold every remaining
// codeword that shares its prefix, so it grows until those codewords fill
// it.
func subtableBits(remaining *[maxCodeLen + 1]uint16, codeLen, tableBits uint) uint {
	subBits := codeLen - tableBits
	used := uint32(remaining[codeLen])

	for used < 1<<subBits && tableBits+subBits < maxCodeLen {
		subBits++
		used = used<<1 + uint32(remaining[tableBits+subBits])
	}

	return subBits
}

// countLengths returns how many codewords have each length, with count[0]
// cleared. Runs of equal lengths are common, so it spreads the increments
// over four histograms. A single histogram would stall on every increment
// of the counter that the previous one just stored.
func countLengths(lens []uint8) [maxCodeLen + 1]uint16 {
	var hist [4][maxCodeLen + 1]uint16

	idx := 0
	for ; idx+4 <= len(lens); idx += 4 {
		hist[0][lens[idx]&maxCodeLen]++
		hist[1][lens[idx+1]&maxCodeLen]++
		hist[2][lens[idx+2]&maxCodeLen]++
		hist[3][lens[idx+3]&maxCodeLen]++
	}

	for ; idx < len(lens); idx++ {
		hist[0][lens[idx]&maxCodeLen]++
	}

	var count [maxCodeLen + 1]uint16
	for codeLen := 1; codeLen <= maxCodeLen; codeLen++ {
		count[codeLen] = hist[0][codeLen] + hist[1][codeLen] + hist[2][codeLen] + hist[3][codeLen]
	}

	return count
}

func fillInvalid(t []uint32) {
	for idx := range t {
		t[idx] = flagInvalid
	}
}

const reverseBits = 16

// reverse returns the low n bits of code in reverse order. Deflate packs
// Huffman codewords starting from their most significant bit, while the
// decoder reads the stream from the least significant bit.
func reverse(code uint32, n uint) uint32 {
	return uint32(bits.Reverse16(uint16(code))) >> (reverseBits - n) //nolint:gosec // at most maxCodeLen bits.
}
