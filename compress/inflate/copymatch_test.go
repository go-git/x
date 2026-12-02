package inflate_test

import (
	"bytes"
	stdflate "compress/flate"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"testing"

	"github.com/go-git/x/compress/inflate"
)

// bitWriter packs DEFLATE fields least significant bit first.
type bitWriter struct {
	out   []byte
	acc   uint64
	nbits uint
}

func (w *bitWriter) bits(value uint32, count uint) {
	w.acc |= uint64(value) << w.nbits
	w.nbits += count

	for w.nbits >= 8 {
		w.out = append(w.out, byte(w.acc)) //nolint:gosec // keeps the low byte.
		w.acc >>= 8
		w.nbits -= 8
	}
}

// code writes a Huffman code, which DEFLATE packs most significant bit
// first.
func (w *bitWriter) code(value uint32, count uint) {
	w.bits(bits.Reverse32(value)>>(32-count), count)
}

func (w *bitWriter) bytes() []byte {
	if w.nbits > 0 {
		return append(w.out, byte(w.acc)) //nolint:gosec // keeps the low byte.
	}

	return w.out
}

// fixedLitLen writes a literal/length symbol with the fixed Huffman code of
// RFC 1951, section 3.2.6.
func (w *bitWriter) fixedLitLen(sym uint32) {
	switch {
	case sym < 144:
		w.code(0x30+sym, 8)
	case sym < 256:
		w.code(0x190+sym-144, 9)
	case sym < 280:
		w.code(sym-256, 7)
	default:
		w.code(0xc0+sym-280, 8)
	}
}

// lengthBases and distBases are the base values of the length and distance
// symbols of RFC 1951, section 3.2.5. Their extra bits follow from the
// distance to the next base.
//
//nolint:gochecknoglobals // RFC 1951 tables.
var (
	lengthBases = []int{
		3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31,
		35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258,
	}
	distBases = []int{
		1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193,
		257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
	}
)

// symbolFor returns the symbol index, base and extra bit count of value in
// bases. The last base of the length table has no extra bits.
func symbolFor(bases []int, value, limit int) (int, int, uint) {
	idx := len(bases) - 1
	for bases[idx] > value {
		idx--
	}

	next := limit + 1
	if idx+1 < len(bases) {
		next = bases[idx+1]
	}

	return idx, bases[idx], uint(bits.Len(uint(next - bases[idx] - 1)))
}

func (w *bitWriter) match(length, dist int) {
	sym, base, extra := symbolFor(lengthBases, length, 258)
	if length == 258 {
		sym, base, extra = len(lengthBases)-1, 258, 0
	}

	w.fixedLitLen(uint32(257 + sym))   //nolint:gosec // sym is below 29.
	w.bits(uint32(length-base), extra) //nolint:gosec // below 2^5.
	sym, base, extra = symbolFor(distBases, dist, 32768)
	w.code(uint32(sym), 5)           //nolint:gosec // sym is below 30.
	w.bits(uint32(dist-base), extra) //nolint:gosec // below 2^13.
}

// matchStream returns a fixed Huffman block of dist literals followed by
// one match of length and dist, and the output it decodes to.
func matchStream(dist, length int) ([]byte, []byte) {
	var writer bitWriter

	writer.bits(1, 1)
	writer.bits(1, 2)

	want := make([]byte, 0, dist+length)
	for idx := range dist {
		lit := byte(idx*7 + idx/251)
		writer.fixedLitLen(uint32(lit))

		want = append(want, lit)
	}

	writer.match(length, dist)
	writer.fixedLitLen(256)

	for range length {
		want = append(want, want[len(want)-dist])
	}

	return writer.bytes(), want
}

// TestCopyMatchBoundaries decodes matches at the distances and lengths
// where copyMatch changes strategy, the word-sized copy, the single-byte
// splat and the overlapping copy, into destinations with every amount of
// slack after the output up to one word.
func TestCopyMatchBoundaries(t *testing.T) {
	t.Parallel()

	dists := []int{1, 2, 3, 4, 5, 6, 7, 8, 9, 15, 16, 17, 31, 32, 33, 255, 256, 257, 32767, 32768}
	lengths := []int{3, 4, 5, 7, 8, 9, 10, 11, 15, 16, 17, 31, 32, 33, 34, 66, 130, 257, 258}

	for _, dist := range dists {
		t.Run(fmt.Sprintf("dist=%d", dist), func(t *testing.T) {
			t.Parallel()

			for _, length := range lengths {
				src, want := matchStream(dist, length)

				ref, err := io.ReadAll(stdflate.NewReader(bytes.NewReader(src)))
				if err != nil || !bytes.Equal(ref, want) {
					t.Fatalf("length %d: the test stream is wrong: compress/flate err %v", length, err)
				}

				for slack := range 10 {
					checkMatch(t, src, want, len(want)+slack)
				}

				_, _, err = inflate.Decompress(make([]byte, len(want)-1), src)
				if !errors.Is(err, inflate.ErrShortBuffer) {
					t.Fatalf("length %d into %d bytes: err = %v, want ErrShortBuffer", length, len(want)-1, err)
				}
			}
		})
	}
}

func checkMatch(t *testing.T, src, want []byte, size int) {
	t.Helper()

	dst := make([]byte, size)

	written, consumed, err := inflate.Decompress(dst, src)
	if err != nil || written != len(want) || consumed != len(src) || !bytes.Equal(dst[:written], want) {
		t.Fatalf("%d bytes into %d: written %d, consumed %d of %d, err %v",
			len(want), size, written, consumed, len(src), err)
	}
}
