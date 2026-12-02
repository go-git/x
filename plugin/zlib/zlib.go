// The reader and writer are derived from src/compress/zlib/reader.go and
// src/compress/zlib/writer.go in Go 1.26.11[1], and distributed under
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
// [1]: https://github.com/golang/go/tree/go1.26.11/src/compress/zlib
// [2]: https://github.com/golang/go/blob/go1.26.11/LICENSE

// Package zlib reads and writes zlib streams (RFC 1950) using
// klauspost/compress/flate for deflate and SIMD-accelerated Adler-32
// checksums from github.com/go-git/x/simd/adler32.
//
// Its API mirrors compress/zlib and github.com/klauspost/compress/zlib, so
// it can replace either by changing the import path. [Provider] plugs the
// same implementation into go-git through its zlib plugin.
//
// Both compress/zlib and klauspost/compress/zlib compute checksums with
// hash/adler32, and neither offers a way to replace it. This package
// exists to own the zlib framing so that the faster checksum can be used.
package zlib

import (
	"bufio"
	stdzlib "compress/zlib"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/go-git/x/simd/adler32"
	"github.com/klauspost/compress/flate"
)

// Compression levels, matching compress/zlib.
const (
	NoCompression      = flate.NoCompression
	BestSpeed          = flate.BestSpeed
	BestCompression    = flate.BestCompression
	DefaultCompression = flate.DefaultCompression
	HuffmanOnly        = flate.HuffmanOnly

	// ConstantCompression is kept for compatibility with
	// klauspost/compress/zlib.
	//
	// Deprecated: Use HuffmanOnly.
	ConstantCompression = flate.ConstantCompression
)

// The reader errors are the ones compress/zlib defines, as in
// klauspost/compress/zlib, so that callers checking for them with
// errors.Is keep working whichever package returned them.
var (
	// ErrChecksum is returned when reading a stream whose Adler-32
	// checksum does not match the decompressed data.
	ErrChecksum = stdzlib.ErrChecksum
	// ErrDictionary is returned when reading a stream that requires a
	// preset dictionary other than the one provided.
	ErrDictionary = stdzlib.ErrDictionary
	// ErrHeader is returned when reading a stream with an invalid header.
	ErrHeader = stdzlib.ErrHeader
	// ErrLevel is returned when creating a Writer with an unsupported
	// compression level.
	ErrLevel = errors.New("zlib: invalid compression level")

	// errClosed is returned when writing to or flushing a closed Writer.
	errClosed = errors.New("zlib: write to closed writer")

	errDecompressor = errors.New("zlib: flate reader does not implement flate.Resetter")
)

const (
	// methodDeflate is the only compression method defined by RFC 1950.
	methodDeflate = 8
	// maxWindowBits is the largest CINFO value, a 32 KiB window.
	maxWindowBits = 7
	// flagDict is the FDICT bit in the FLG header byte.
	flagDict = 0x20
	// flevelShift positions the FLEVEL bits in the FLG header byte.
	flevelShift = 6
	// checkDivisor is the value CMF*256 + FLG must be a multiple of.
	checkDivisor = 31

	headerSize   = 2
	checksumSize = 4
)

// FLEVEL values written to the header, as defined by RFC 1950.
const (
	flevelFastest byte = iota
	flevelFast
	flevelDefault
	flevelMaximum
)

// Resetter resets a reader returned by NewReader or NewReaderDict to read
// a new stream, without allocating a new decompressor.
type Resetter interface {
	Reset(r io.Reader, dict []byte) error
}

type decompressor interface {
	io.ReadCloser
	flate.Resetter
}

type reader struct {
	src          flate.Reader
	decompressor decompressor
	err          error
	buf          *bufio.Reader
	digest       uint32
	scratch      [checksumSize]byte
}

// NewReader returns a reader that decompresses the zlib stream read from
// src. If src does not implement io.ByteReader it is wrapped in a
// bufio.Reader, which may read past the end of the stream.
//
// The returned reader implements [Resetter]. Closing it does not close src.
func NewReader(src io.Reader) (io.ReadCloser, error) {
	return NewReaderDict(src, nil)
}

// NewReaderDict is like NewReader but uses a preset dictionary. It is
// ignored if the stream header does not ask for one.
func NewReaderDict(src io.Reader, dict []byte) (io.ReadCloser, error) {
	zreader, err := newReader(src, dict)
	if err != nil {
		return nil, err
	}

	return zreader, nil
}

func newReader(src io.Reader, dict []byte) (*reader, error) {
	zreader := new(reader)

	err := zreader.Reset(src, dict)
	if err != nil {
		return nil, err
	}

	return zreader, nil
}

// Reset discards the reader state and starts reading a new stream from src.
func (z *reader) Reset(src io.Reader, dict []byte) error {
	z.digest = 1
	z.setSource(src)

	useDict, err := z.readHeader(dict)
	if err != nil {
		z.err = err

		return err
	}

	if !useDict {
		dict = nil
	}

	z.err = z.resetDecompressor(dict)

	return z.err
}

func (z *reader) Read(out []byte) (int, error) {
	if z.err != nil {
		return 0, z.err
	}

	var read int

	read, z.err = z.decompressor.Read(out)
	z.digest = adler32.Update(z.digest, out[:read])

	if !errors.Is(z.err, io.EOF) {
		return read, z.err
	}

	_, err := io.ReadFull(z.src, z.scratch[:checksumSize])
	if err != nil {
		z.err = noEOF(err)

		return read, z.err
	}

	if binary.BigEndian.Uint32(z.scratch[:checksumSize]) != z.digest {
		z.err = ErrChecksum

		return read, z.err
	}

	return read, io.EOF
}

// Close does not close the underlying reader. It returns any error
// encountered while reading, other than io.EOF.
func (z *reader) Close() error {
	if z.err != nil && !errors.Is(z.err, io.EOF) {
		return z.err
	}

	z.err = z.decompressor.Close()

	return z.err
}

func (z *reader) setSource(src io.Reader) {
	if fr, ok := src.(flate.Reader); ok {
		z.src = fr

		// The buffer is kept for reuse, but must not keep the previous
		// source alive.
		if z.buf != nil {
			z.buf.Reset(nil)
		}

		return
	}

	if z.buf == nil {
		z.buf = bufio.NewReader(src)
	} else {
		z.buf.Reset(src)
	}

	z.src = z.buf
}

// readHeader consumes the CMF and FLG bytes and, when FDICT is set, the
// dictionary checksum. It reports whether the stream uses dict.
func (z *reader) readHeader(dict []byte) (bool, error) {
	_, err := io.ReadFull(z.src, z.scratch[:headerSize])
	if err != nil {
		return false, noEOF(err)
	}

	cmf, flg := z.scratch[0], z.scratch[1]
	if cmf&0x0f != methodDeflate || cmf>>4 > maxWindowBits || (uint16(cmf)<<8|uint16(flg))%checkDivisor != 0 {
		return false, ErrHeader
	}

	if flg&flagDict == 0 {
		return false, nil
	}

	_, err = io.ReadFull(z.src, z.scratch[:checksumSize])
	if err != nil {
		return false, noEOF(err)
	}

	if binary.BigEndian.Uint32(z.scratch[:checksumSize]) != adler32.Checksum(dict) {
		return false, ErrDictionary
	}

	return true, nil
}

func (z *reader) resetDecompressor(dict []byte) error {
	if z.decompressor != nil {
		//nolint:wrapcheck // flate errors are returned as is, matching compress/zlib.
		return z.decompressor.Reset(z.src, dict)
	}

	dec, ok := flate.NewReaderDict(z.src, dict).(decompressor)
	if !ok {
		return errDecompressor
	}

	z.decompressor = dec

	return nil
}

func noEOF(err error) error {
	if errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}

	return err
}

// Writer compresses data written to it into a zlib stream.
type Writer struct {
	dst         io.Writer
	err         error
	compressor  *flate.Writer
	dict        []byte
	level       int
	digest      uint32
	scratch     [checksumSize]byte
	wroteHeader bool
	closed      bool
}

// NewWriter returns a Writer using DefaultCompression.
func NewWriter(dst io.Writer) *Writer {
	zw, _ := NewWriterLevelDict(dst, DefaultCompression, nil)

	return zw
}

// NewWriterLevel returns a Writer using the given compression level, which
// must be between HuffmanOnly and BestCompression.
func NewWriterLevel(dst io.Writer, level int) (*Writer, error) {
	return NewWriterLevelDict(dst, level, nil)
}

// NewWriterLevelDict is like NewWriterLevel but uses a preset dictionary.
// A nil dict means no dictionary.
func NewWriterLevelDict(dst io.Writer, level int, dict []byte) (*Writer, error) {
	if level < HuffmanOnly || level > BestCompression {
		return nil, fmt.Errorf("%w: %d", ErrLevel, level)
	}

	return &Writer{
		dst:         dst,
		err:         nil,
		compressor:  nil,
		dict:        dict,
		level:       level,
		digest:      1,
		scratch:     [checksumSize]byte{},
		wroteHeader: false,
		closed:      false,
	}, nil
}

// Reset discards the writer state and makes it write a new stream to dst,
// keeping the compression level and dictionary. It may be called after
// Close.
func (z *Writer) Reset(dst io.Writer) {
	z.dst = dst
	if z.compressor != nil {
		z.compressor.Reset(dst)
	}

	z.digest = 1
	z.err = nil
	z.wroteHeader = false
	z.closed = false
}

// headerLevel maps a compression level to its FLEVEL value, following
// compress/zlib so that headers are byte-identical to the ones it writes.
func headerLevel(level int) byte {
	switch level {
	case HuffmanOnly, NoCompression, BestSpeed:
		return flevelFastest
	case 2, 3, 4, 5: //nolint:mnd // levels between BestSpeed and the default.
		return flevelFast
	case DefaultCompression, 6: //nolint:mnd // 6 is the level DefaultCompression maps to.
		return flevelDefault
	default:
		return flevelMaximum
	}
}

// Write compresses data into the stream. It fails once the Writer is
// closed, until Reset.
func (z *Writer) Write(data []byte) (int, error) {
	if z.closed {
		return 0, errClosed
	}

	if !z.wroteHeader {
		z.err = z.writeHeader()
	}

	if z.err != nil {
		return 0, z.err
	}

	if len(data) == 0 {
		return 0, nil
	}

	written, err := z.compressor.Write(data)
	if err != nil {
		z.err = err

		return written, err //nolint:wrapcheck // flate errors are returned as is, matching compress/zlib.
	}

	z.digest = adler32.Update(z.digest, data)

	return written, nil
}

// Flush writes any pending compressed data to the underlying writer
// without ending the stream. It fails once the Writer is closed, until
// Reset.
func (z *Writer) Flush() error {
	if z.closed {
		return errClosed
	}

	if !z.wroteHeader {
		z.err = z.writeHeader()
	}

	if z.err != nil {
		return z.err
	}

	z.err = z.compressor.Flush()

	return z.err
}

// Close ends the stream and writes the Adler-32 trailer. It does not close
// the underlying writer. Closing a closed Writer writes nothing and returns
// the result of the first Close.
func (z *Writer) Close() error {
	if z.closed {
		return z.err
	}

	z.closed = true

	if !z.wroteHeader {
		z.err = z.writeHeader()
	}

	if z.err != nil {
		return z.err
	}

	z.err = z.compressor.Close()
	if z.err != nil {
		return z.err
	}

	binary.BigEndian.PutUint32(z.scratch[:], z.digest)
	_, z.err = z.dst.Write(z.scratch[:checksumSize])

	return z.err
}

// writeHeader writes the CMF and FLG bytes, and the dictionary checksum
// when a dictionary is set.
func (z *Writer) writeHeader() error {
	z.wroteHeader = true

	cmf := byte(maxWindowBits<<4 | methodDeflate)

	flg := headerLevel(z.level) << flevelShift
	if z.dict != nil {
		flg |= flagDict
	}

	flg += byte(checkDivisor - (uint16(cmf)<<8|uint16(flg))%checkDivisor)

	z.scratch[0], z.scratch[1] = cmf, flg

	_, err := z.dst.Write(z.scratch[:headerSize])
	if err != nil {
		return err //nolint:wrapcheck // returned as is, matching compress/zlib.
	}

	if z.dict != nil {
		binary.BigEndian.PutUint32(z.scratch[:], adler32.Checksum(z.dict))

		_, err = z.dst.Write(z.scratch[:checksumSize])
		if err != nil {
			return err //nolint:wrapcheck // returned as is, matching compress/zlib.
		}
	}

	if z.compressor != nil {
		return nil
	}

	z.compressor, err = flate.NewWriterDict(z.dst, z.level, z.dict)
	if err != nil {
		return fmt.Errorf("zlib: create compressor: %w", err)
	}

	return nil
}
