package zlib_test

import (
	"bytes"
	stdzlib "compress/zlib"
	"io"
	"strconv"
	"testing"

	kzlib "github.com/klauspost/compress/zlib"

	"github.com/go-git/x/plugin/zlib"
)

type resetWriter interface {
	io.WriteCloser
	Reset(dst io.Writer)
}

type benchImpl struct {
	newReader func(src io.Reader) (io.ReadCloser, error)
	newWriter func(dst io.Writer, level int) (resetWriter, error)
	name      string
}

func benchImpls() []benchImpl {
	return []benchImpl{
		{
			newReader: stdzlib.NewReader,
			newWriter: func(dst io.Writer, level int) (resetWriter, error) { return stdzlib.NewWriterLevel(dst, level) },
			name:      "stdlib",
		},
		{
			newReader: kzlib.NewReader,
			newWriter: func(dst io.Writer, level int) (resetWriter, error) { return kzlib.NewWriterLevel(dst, level) },
			name:      "klauspost",
		},
		{
			newReader: zlib.NewReader,
			newWriter: func(dst io.Writer, level int) (resetWriter, error) { return zlib.NewWriterLevel(dst, level) },
			name:      "simd",
		},
	}
}

// Object-like sizes: small trees and commits, typical source files, and
// large blobs.
func benchSizes() []int {
	return []int{256, 4 << 10, 64 << 10, 1 << 20}
}

// BenchmarkDecompress reuses one reader through Reset, as go-git's pools
// and entiredb's packfile code do. Throughput is in uncompressed bytes.
func BenchmarkDecompress(b *testing.B) {
	for _, size := range benchSizes() {
		compressed := stdCompress(b, sampleData(size), nil, zlib.DefaultCompression)

		for _, impl := range benchImpls() {
			b.Run(impl.name+"/"+strconv.Itoa(size), func(b *testing.B) {
				benchmarkDecompress(b, impl, compressed, size)
			})
		}
	}
}

func benchmarkDecompress(b *testing.B, impl benchImpl, compressed []byte, size int) {
	b.Helper()

	src := bytes.NewReader(compressed)

	zreader, err := impl.newReader(src)
	if err != nil {
		b.Fatal(err)
	}

	resetter, ok := zreader.(zlib.Resetter)
	if !ok {
		b.Fatalf("%T does not implement Resetter", zreader)
	}

	buf := make([]byte, 32<<10)

	b.SetBytes(int64(size))
	b.ReportAllocs()

	for b.Loop() {
		src.Reset(compressed)

		err = resetter.Reset(src, nil)
		if err != nil {
			b.Fatal(err)
		}

		_, err = io.CopyBuffer(io.Discard, zreader, buf)
		if err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkCompress uses BestSpeed, the level entiredb writes packs with.
func BenchmarkCompress(b *testing.B) {
	for _, size := range benchSizes() {
		data := sampleData(size)

		for _, impl := range benchImpls() {
			b.Run(impl.name+"/"+strconv.Itoa(size), func(b *testing.B) {
				zwriter, err := impl.newWriter(io.Discard, zlib.BestSpeed)
				if err != nil {
					b.Fatal(err)
				}

				b.SetBytes(int64(size))
				b.ReportAllocs()

				for b.Loop() {
					zwriter.Reset(io.Discard)
					writeAndClose(b, zwriter, data)
				}
			})
		}
	}
}
