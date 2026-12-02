package inflate_test

import (
	"bytes"
	stdzlib "compress/zlib"
	"errors"
	"io"
	"path"
	"strconv"
	"testing"

	kzlib "github.com/klauspost/compress/zlib"

	"github.com/go-git/x/compress/inflate"
)

// impl decompresses strm into dst, which has exactly strm.size bytes.
type impl struct {
	run  func(tb testing.TB, strm stream, dst []byte)
	name string
}

type resetReader interface {
	io.Reader
	Reset(r io.Reader, dict []byte) error
}

// readerImpl reuses one streaming reader through Reset, as pooled readers
// do. It reads one byte past the declared size so that the reader reaches
// the end of the stream and verifies its checksum.
func readerImpl(name string, newReader func(io.Reader) (io.ReadCloser, error)) impl {
	var (
		zlibReader resetReader
		src        bytes.Reader
		one        [1]byte
	)

	return impl{
		name: name,
		run: func(tb testing.TB, strm stream, dst []byte) {
			tb.Helper()

			src.Reset(strm.src)

			if zlibReader == nil {
				r, err := newReader(&src)
				if err != nil {
					tb.Fatal(err)
				}

				zlibReader = r.(resetReader) //nolint:forcetypeassert // both zlib readers implement Reset.
			} else {
				err := zlibReader.Reset(&src, nil)
				if err != nil {
					tb.Fatal(err)
				}
			}

			_, err := io.ReadFull(zlibReader, dst)
			if err != nil {
				tb.Fatal(err)
			}

			_, err = zlibReader.Read(one[:])
			if !errors.Is(err, io.EOF) {
				tb.Fatalf("read past end: %v", err)
			}
		},
	}
}

func impls() []impl {
	return []impl{
		readerImpl("stdlib", stdzlib.NewReader),
		readerImpl("klauspost", kzlib.NewReader),
		{
			name: "inflate",
			run: func(tb testing.TB, strm stream, dst []byte) {
				tb.Helper()

				_, _, err := inflate.DecompressZlib(dst, strm.src)
				if err != nil {
					tb.Fatal(err)
				}
			},
		},
	}
}

// BenchmarkPack decompresses every object of packfiles that C Git
// compressed, as a Git object reader does. Throughput is in uncompressed
// bytes.
func BenchmarkPack(b *testing.B) {
	for _, url := range fixturePacks() {
		streams := packStreams(b, fixturePack(b, url))

		total, largest := 0, 0
		for _, strm := range streams {
			total += strm.size
			largest = max(largest, strm.size)
		}

		name := path.Base(url)

		for _, candidate := range impls() {
			b.Run(name+"/"+candidate.name, func(b *testing.B) {
				buf := make([]byte, largest)

				b.SetBytes(int64(total))
				b.ReportAllocs()

				for b.Loop() {
					for _, strm := range streams {
						candidate.run(b, strm, buf[:strm.size])
					}
				}
			})
		}
	}
}

// BenchmarkSize decompresses Git objects compressed by compress/zlib at
// the default level, at object-like sizes.
func BenchmarkSize(b *testing.B) {
	var source []byte

	for _, strm := range packStreams(b, fixturePack(b, fixturePacks()[0])) {
		if len(source) >= 1<<20 {
			break
		}

		dst := make([]byte, strm.size)

		_, _, err := inflate.DecompressZlib(dst, strm.src)
		if err != nil {
			b.Fatal(err)
		}

		source = append(source, dst...)
	}

	for _, size := range []int{256, 4 << 10, 64 << 10, 1 << 20} {
		var buf bytes.Buffer

		writeAll(b, stdzlib.NewWriter(&buf), source[:size])

		sample := stream{src: buf.Bytes(), size: size}

		for _, candidate := range impls() {
			b.Run(strconv.Itoa(size)+"/"+candidate.name, func(b *testing.B) {
				dst := make([]byte, size)

				b.SetBytes(int64(size))
				b.ReportAllocs()

				for b.Loop() {
					candidate.run(b, sample, dst)
				}
			})
		}
	}
}
