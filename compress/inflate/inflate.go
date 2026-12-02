// Parts of the decoder in this file are derived from libdeflate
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

// Package inflate decodes DEFLATE (RFC 1951) and zlib (RFC 1950) streams
// that are held entirely in memory into a caller-provided buffer.
//
// It suits callers that know the decompressed size up front, such as Git
// packfile and loose object readers. Decoding straight into the
// destination avoids the sliding window, the copy out of it and the
// io.Reader plumbing of streaming decoders.
//
// The decoder is derived in part from libdeflate
// (https://github.com/ebiggers/libdeflate), whose MIT license is in
// COPYING.libdeflate. It takes from libdeflate the 64-bit bit buffer
// refilled with whole-word loads, the layout of the decode table entries
// and the construction of the decode subtables.
package inflate

import (
	"encoding/binary"
	"errors"
	"io"
	"sync"

	"github.com/go-git/x/simd/adler32"
)

var (
	// ErrCorrupt is returned for a stream that is not valid DEFLATE.
	ErrCorrupt = errors.New("inflate: corrupt input")
	// ErrShortBuffer is returned when the stream decodes to more bytes than
	// fit in the destination.
	ErrShortBuffer = errors.New("inflate: destination too short")
	// ErrHeader is returned for an invalid zlib header.
	ErrHeader = errors.New("inflate: invalid zlib header")
	// ErrDictionary is returned for a zlib stream that needs a preset
	// dictionary. Preset dictionaries are not supported.
	ErrDictionary = errors.New("inflate: zlib preset dictionary not supported")
	// ErrChecksum is returned when the Adler-32 checksum of a zlib stream
	// does not match its decompressed data.
	ErrChecksum = errors.New("inflate: invalid zlib checksum")
)

const (
	// maxOverread is how many bytes past the end of the input the bit
	// buffer may hold. The bit buffer holds at most 8 bytes, so a valid
	// stream never needs more. The decoder fills them with zeros and checks
	// at the end of the stream that it did not consume any of them.
	maxOverread = 8

	// wordBytes is the size of the loads that refill the bit buffer and of
	// the stores that copy matches.
	wordBytes = 8

	// A refill leaves at least refillBits bits in the bit buffer, and the
	// byte count it loads is (refillMaxBits-bitsLeft)/8.
	refillBits    = 56
	refillMaxBits = 63

	// minMatchBits is how many bits a literal/length codeword, its extra
	// bits, a distance codeword and its extra bits take at most.
	minMatchBits = 48

	// fastLiterals is how many literals decode after one refill check.
	// Each takes at most litlenTableBits of the minMatchBits available.
	fastLiterals = 3

	litlenMask  = 1<<litlenTableBits - 1
	distMask    = 1<<distTableBits - 1
	precodeMask = 1<<precodeTableBits - 1

	blockHeaderBits = 3
	blockStored     = 0
	blockFixed      = 1
	blockDynamic    = 2

	// A stored block starts at a byte boundary with a 16-bit length and its
	// one's complement.
	storedHeaderBytes = 4

	// A dynamic block header holds HLIT, HDIST and HCLEN in dynHeaderBits
	// bits, then three bits for each code length of the precode.
	dynHeaderBits    = 14
	hlitBits         = 5
	hdistBits        = 5
	hclenMask        = 0xf
	minNumPrecode    = 4
	precodeLenBits   = 3
	precodeLenMask   = 1<<precodeLenBits - 1
	maxPrecodeSymBit = precodeTableBits + 7

	// Precode symbols below symRepeatPrev are code lengths. The others
	// repeat a length, with the extra bits and the base repeat count given
	// below.
	symRepeatPrev        = 16
	symRepeatZero        = 17
	repeatPrevBits       = 2
	repeatPrevBase       = 3
	repeatZeroBits       = 3
	repeatZeroBase       = 3
	repeatZeroLongBits   = 7
	repeatZeroLongBase   = 11
	hlitMask, hdistMask  = 1<<hlitBits - 1, 1<<hdistBits - 1
	hdistShift, hclShift = hlitBits, hlitBits + hdistBits

	zlibHeaderSize  = 2
	zlibTrailerSize = 4
	zlibDeflate     = 8
	zlibMethodMask  = 0x0f
	zlibWindowShift = 4
	zlibMaxWindow   = 7
	zlibFlagDict    = 0x20
	zlibCheckMod    = 31
	byteBits        = 8
	byteShift       = 3

	// byteSpread multiplies a byte into every byte of a 64-bit word.
	byteSpread = 0x0101010101010101
)

// Decompressor holds the decode tables for dynamic Huffman blocks. Its
// zero value is ready to use. A Decompressor must not be used by more than
// one goroutine at a time. It is large, so reuse it rather than creating
// one per call.
type Decompressor struct {
	litlen  [litlenTableSize]uint32
	dist    [distTableSize]uint32
	precode [precodeTableSize]uint32
	lens    [maxDynLitlen + maxDynDist]uint8
	sorted  [numLitlenSyms]uint16
}

//nolint:gochecknoglobals // a pool of large decode tables shared by the package level functions.
var pool = sync.Pool{New: func() any { return new(Decompressor) }}

// Decompress decodes the raw DEFLATE stream at the start of src into dst.
// It returns the number of bytes written to dst and read from src. Bytes
// of src after the stream are ignored. The contents of dst past the
// written bytes are unspecified.
//
// A stream that decodes to fewer bytes than len(dst) is not an error, so a
// caller that knows the decoded size must check the bytes written against
// it, and must not use dst past them.
func Decompress(dst, src []byte) (int, int, error) {
	d := pool.Get().(*Decompressor) //nolint:forcetypeassert // pool only holds *Decompressor
	written, consumed, err := d.Decompress(dst, src)
	pool.Put(d)

	return written, consumed, err
}

// DecompressZlib decodes the zlib stream at the start of src into dst and
// verifies its checksum. It returns the number of bytes written to dst and
// read from src, including the zlib header and trailer. As with Decompress,
// a caller that knows the decoded size must check the bytes written.
func DecompressZlib(dst, src []byte) (int, int, error) {
	d := pool.Get().(*Decompressor) //nolint:forcetypeassert // pool only holds *Decompressor
	written, consumed, err := d.DecompressZlib(dst, src)
	pool.Put(d)

	return written, consumed, err
}

// DecompressZlib is like the package level DecompressZlib but uses the
// tables of d. A nil d uses a Decompressor from a shared pool, as the
// package level DecompressZlib does.
func (d *Decompressor) DecompressZlib(dst, src []byte) (int, int, error) {
	if len(src) < zlibHeaderSize {
		return 0, 0, io.ErrUnexpectedEOF
	}

	cmf, flg := src[0], src[1]
	if cmf&zlibMethodMask != zlibDeflate || cmf>>zlibWindowShift > zlibMaxWindow ||
		(uint(cmf)<<byteBits|uint(flg))%zlibCheckMod != 0 {
		return 0, 0, ErrHeader
	}

	if flg&zlibFlagDict != 0 {
		return 0, 0, ErrDictionary
	}

	written, consumed, err := d.Decompress(dst, src[zlibHeaderSize:])
	if err != nil {
		return written, zlibHeaderSize + consumed, err
	}

	end := zlibHeaderSize + consumed
	if len(src)-end < zlibTrailerSize {
		return written, len(src), io.ErrUnexpectedEOF
	}

	if binary.BigEndian.Uint32(src[end:]) != adler32.Checksum(dst[:written]) {
		return written, end + zlibTrailerSize, ErrChecksum
	}

	return written, end + zlibTrailerSize, nil
}

// bitReader is the decoder's view of the input. The decode loop copies it
// into locals so that its fields stay in registers.
type bitReader struct {
	bitBuf   uint64
	bitsLeft uint
	inPos    int
}

// refill loads input until the bit buffer holds more than refillBits bits.
// While at least 8 input bytes remain it does so with one unaligned load.
// Near the end of src it loads a byte at a time and pads with zeros. It
// reports false once the padding would exceed maxOverread.
//
// Bits above bitsLeft may hold input bytes that a later refill loads
// again into the same positions, which is harmless.
func (input *bitReader) refill(src []byte) bool {
	if input.inPos+wordBytes <= len(src) {
		input.bitBuf |= binary.LittleEndian.Uint64(src[input.inPos:]) << input.bitsLeft
		input.inPos += int((refillMaxBits - input.bitsLeft) >> byteShift)
		input.bitsLeft |= refillBits

		return true
	}

	for input.bitsLeft <= refillBits {
		if input.inPos < len(src) {
			input.bitBuf |= uint64(src[input.inPos]) << input.bitsLeft
		} else if input.inPos >= len(src)+maxOverread {
			return false
		}

		input.inPos++
		input.bitsLeft += byteBits
	}

	return true
}

func (input *bitReader) take(n uint) uint64 {
	value := input.bitBuf & (1<<n - 1)
	input.bitBuf >>= n
	input.bitsLeft -= n

	return value
}

// consumed returns how many bytes of src the stream used. A value past
// len(src) means the stream needed bytes that are not there.
func (input *bitReader) consumed() int {
	return input.inPos - int(input.bitsLeft>>byteShift)
}

// Decompress is like the package level Decompress but uses the tables of d.
// A nil d uses a Decompressor from a shared pool, as the package level
// Decompress does.
func (d *Decompressor) Decompress(dst, src []byte) (int, int, error) {
	if d == nil {
		return Decompress(dst, src)
	}

	var (
		input bitReader
		out   int
	)

	for {
		if !input.refill(src) {
			return out, len(src), io.ErrUnexpectedEOF
		}

		final := input.take(1) != 0

		var err error

		out, err = d.block(&input, dst, src, out)
		if err != nil {
			return out, min(input.inPos, len(src)), err
		}

		if final {
			break
		}
	}

	consumed := input.consumed()
	if consumed > len(src) {
		return out, len(src), io.ErrUnexpectedEOF
	}

	return out, consumed, nil
}

// block decodes one block after its final bit.
func (d *Decompressor) block(input *bitReader, dst, src []byte, out int) (int, error) {
	switch input.take(blockHeaderBits - 1) {
	case blockStored:
		return d.stored(input, dst, src, out)
	case blockFixed:
		return decodeHuffman(input, dst, src, out, &static.fixedLitlen, &static.fixedDist)
	case blockDynamic:
		err := d.readDynamicHeader(input, src)
		if err != nil {
			return out, err
		}

		return decodeHuffman(input, dst, src, out, &d.litlen, &d.dist)
	default:
		return out, ErrCorrupt
	}
}

// stored copies a stored block. It realigns the input to the byte after
// the block header and leaves the bit buffer empty.
func (*Decompressor) stored(input *bitReader, dst, src []byte, out int) (int, error) {
	input.inPos = input.consumed()
	input.bitBuf, input.bitsLeft = 0, 0

	if len(src)-input.inPos < storedHeaderBytes {
		return out, io.ErrUnexpectedEOF
	}

	size := int(binary.LittleEndian.Uint16(src[input.inPos:]))
	if uint16(size) != ^binary.LittleEndian.Uint16(src[input.inPos+2:]) { //nolint:gosec // size came from a uint16.
		return out, ErrCorrupt
	}

	input.inPos += storedHeaderBytes
	if len(src)-input.inPos < size {
		return out, io.ErrUnexpectedEOF
	}

	if len(dst)-out < size {
		return out, ErrShortBuffer
	}

	copy(dst[out:out+size], src[input.inPos:input.inPos+size])
	input.inPos += size

	return out + size, nil
}

// decodeHuffman decodes the symbols of a Huffman block until its end of
// block symbol. It keeps the bit reader in plain locals and writes them
// back once on exit. A struct behind a pointer, or locals captured by a
// deferred closure, would be reloaded from memory on every symbol.
//
//nolint:gocognit,cyclop,funlen // one hot loop keeps bit buffer state in registers.
func decodeHuffman(
	inputp *bitReader, dst, src []byte, out int,
	litlenTable *[litlenTableSize]uint32, distTable *[distTableSize]uint32,
) (int, error) {
	bitBuf, bitsLeft, inPos := inputp.bitBuf, inputp.bitsLeft, inputp.inPos

	var err error

decode:
	for {
		if bitsLeft < minMatchBits {
			if inPos+wordBytes <= len(src) {
				bitBuf |= binary.LittleEndian.Uint64(src[inPos:]) << bitsLeft
				inPos += int((refillMaxBits - bitsLeft) >> byteShift)
				bitsLeft |= refillBits
			} else {
				input := bitReader{bitBuf: bitBuf, bitsLeft: bitsLeft, inPos: inPos}
				if !input.refill(src) {
					inPos, err = input.inPos, io.ErrUnexpectedEOF

					break decode
				}

				bitBuf, bitsLeft, inPos = input.bitBuf, input.bitsLeft, input.inPos
			}
		}

		entry := litlenTable[bitBuf&litlenMask]

		// Literals dominate most streams. A literal from the main table
		// takes at most litlenTableBits bits, so fastLiterals of them
		// decode without another refill check.
		if entry&flagLiteral != 0 && len(dst)-out >= fastLiterals {
			for range fastLiterals {
				codeLen := uint(entry & entryLenMask)
				bitBuf >>= codeLen
				bitsLeft -= codeLen
				dst[out] = byte(entry >> entryValueShift) //nolint:gosec // literal entries hold a byte value.
				out++

				entry = litlenTable[bitBuf&litlenMask]
				if entry&flagLiteral == 0 {
					break
				}
			}

			continue
		}

		if entry&flagSubtable != 0 {
			if entry&flagEOB != 0 {
				err = ErrCorrupt

				break decode
			}

			bitBuf >>= litlenTableBits
			bitsLeft -= litlenTableBits
			sub := uint64(1)<<((entry>>entryExtraShift)&entryExtraMask) - 1
			entry = litlenTable[uint64(entry>>entryValueShift)+bitBuf&sub]
		}

		codeLen := uint(entry & entryLenMask)
		bitBuf >>= codeLen
		bitsLeft -= codeLen

		if entry&flagLiteral != 0 {
			if out >= len(dst) {
				err = ErrShortBuffer

				break decode
			}

			dst[out] = byte(entry >> entryValueShift) //nolint:gosec // literal entries hold a byte value.
			out++

			continue
		}

		if entry&flagEOB != 0 {
			break decode
		}

		extra := uint((entry >> entryExtraShift) & entryExtraMask)
		length := int(entry>>entryValueShift) + int(bitBuf&(1<<extra-1)) //nolint:gosec // at most 5 extra bits.
		bitBuf >>= extra
		bitsLeft -= extra

		distEntry := distTable[bitBuf&distMask]
		if distEntry&flagSubtable != 0 {
			if distEntry&flagEOB != 0 {
				err = ErrCorrupt

				break decode
			}

			bitBuf >>= distTableBits
			bitsLeft -= distTableBits
			sub := uint64(1)<<((distEntry>>entryExtraShift)&entryExtraMask) - 1
			distEntry = distTable[uint64(distEntry>>entryValueShift)+bitBuf&sub]
		}

		codeLen = uint(distEntry & entryLenMask)
		bitBuf >>= codeLen
		bitsLeft -= codeLen

		extra = uint((distEntry >> entryExtraShift) & entryExtraMask)
		dist := int(distEntry>>entryValueShift) + int(bitBuf&(1<<extra-1)) //nolint:gosec // at most 13 extra bits.
		bitBuf >>= extra
		bitsLeft -= extra

		if dist > out {
			err = ErrCorrupt

			break decode
		}

		if length > len(dst)-out {
			err = ErrShortBuffer

			break decode
		}

		out = copyMatch(dst, out, dist, length)
	}

	inputp.bitBuf, inputp.bitsLeft, inputp.inPos = bitBuf, bitsLeft, inPos

	return out, err
}

// copyMatch copies length bytes from dist bytes back to dst[out:] and
// returns the new output position. The caller has checked that the match
// fits in dst and does not reach before its start.
func copyMatch(dst []byte, out, dist, length int) int {
	from := out - dist
	end := out + length

	// With dist >= 8 every 8-byte load reads bytes that are already final.
	// The last store may run up to 7 bytes past end. Those bytes are
	// rewritten by later output, so this needs only room inside dst.
	if dist >= wordBytes && len(dst)-end >= wordBytes {
		for out < end {
			binary.LittleEndian.PutUint64(dst[out:], binary.LittleEndian.Uint64(dst[from:]))
			out += wordBytes
			from += wordBytes
		}

		return end
	}

	if dist == 1 && len(dst)-end >= wordBytes {
		word := uint64(dst[from]) * byteSpread
		for out < end {
			binary.LittleEndian.PutUint64(dst[out:], word)
			out += wordBytes
		}

		return end
	}

	// The bytes between the match start and out are final, and the match
	// repeats them every dist bytes. Copying all of them doubles the run
	// each time, so a short distance takes a few calls to copy, not one
	// step per byte.
	for out < end {
		out += copy(dst[out:end], dst[from:out])
	}

	return end
}

// readDynamicHeader reads the code lengths of a dynamic Huffman block and
// builds its literal/length and distance tables.
func (d *Decompressor) readDynamicHeader(input *bitReader, src []byte) error {
	if input.bitsLeft < dynHeaderBits && !input.refill(src) {
		return io.ErrUnexpectedEOF
	}

	header := input.take(dynHeaderBits)
	numLitlen := int(header&hlitMask) + firstLength
	numDist := int((header>>hdistShift)&hdistMask) + 1
	numPrecode := int((header>>hclShift)&hclenMask) + minNumPrecode

	if numLitlen > maxDynLitlen || numDist > maxDynDist {
		return ErrCorrupt
	}

	err := d.readPrecode(input, src, numPrecode)
	if err != nil {
		return err
	}

	lens := d.lens[:numLitlen+numDist]

	err = d.readCodeLengths(input, src, lens)
	if err != nil {
		return err
	}

	if !buildTable(d.litlen[:], lens[:numLitlen], static.litlenSyms[:], litlenTableBits, d.sorted[:]) ||
		!buildTable(d.dist[:], lens[numLitlen:], static.distSyms[:], distTableBits, d.sorted[:]) {
		return ErrCorrupt
	}

	return nil
}

// readPrecode reads the code lengths of the precode and builds its table.
func (d *Decompressor) readPrecode(input *bitReader, src []byte, numPrecode int) error {
	var precodeLens [numPrecodeSyms]uint8

	for _, sym := range static.precodeOrder[:numPrecode] {
		if input.bitsLeft < precodeLenBits && !input.refill(src) {
			return io.ErrUnexpectedEOF
		}

		precodeLens[sym] = uint8(input.take(precodeLenBits)) //nolint:gosec // three bits.
	}

	if !buildTable(d.precode[:], precodeLens[:], static.precodeSyms[:], precodeTableBits, d.sorted[:]) {
		return ErrCorrupt
	}

	return nil
}

// readCodeLengths decodes the literal/length and distance code lengths
// with the precode table.
func (d *Decompressor) readCodeLengths(input *bitReader, src, lens []byte) error {
	for pos := 0; pos < len(lens); {
		if input.bitsLeft < maxPrecodeSymBit && !input.refill(src) {
			return io.ErrUnexpectedEOF
		}

		entry := d.precode[input.bitBuf&precodeMask]
		if entry&flagSubtable != 0 {
			return ErrCorrupt
		}

		input.take(uint(entry & entryLenMask))

		sym := entry >> entryValueShift
		if sym < symRepeatPrev {
			lens[pos] = byte(sym)
			pos++

			continue
		}

		repeat, value, err := readRepeat(input, sym, lens[:pos])
		if err != nil {
			return err
		}

		if repeat > len(lens)-pos {
			return ErrCorrupt
		}

		for range repeat {
			lens[pos] = value
			pos++
		}
	}

	return nil
}

// readRepeat reads the repeat count of precode symbol sym and returns it
// with the code length to repeat. prev holds the lengths read so far.
func readRepeat(input *bitReader, sym uint32, prev []byte) (int, byte, error) {
	switch sym {
	case symRepeatPrev:
		if len(prev) == 0 {
			return 0, 0, ErrCorrupt
		}

		return repeatPrevBase + int(input.take(repeatPrevBits)), prev[len(prev)-1], nil //nolint:gosec // two bits.
	case symRepeatZero:
		return repeatZeroBase + int(input.take(repeatZeroBits)), 0, nil //nolint:gosec // three bits.
	default:
		return repeatZeroLongBase + int(input.take(repeatZeroLongBits)), 0, nil //nolint:gosec // seven bits.
	}
}
