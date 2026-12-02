//nolint:testpackage // OSS-Fuzz builds fuzz targets only from the package under test.
package inflate

import (
	"bytes"
	stdflate "compress/flate"
	stdzlib "compress/zlib"
	"errors"
	"io"
	"math/rand/v2"
	"sync"
	"testing"
)

// The fuzz targets live in the package itself, not in inflate_test, so
// that OSS-Fuzz can build them. Its builder compiles the test files of the
// fuzzer's directory into the package under test.

// fuzzMaxOutput bounds the decoded size of an input. Larger outputs are
// skipped, so that an input of a few bytes cannot allocate gigabytes.
const fuzzMaxOutput = 1 << 20

// fuzzSeeds returns the uncompressed seed data. OSS-Fuzz runs the body of a
// fuzz target for every input, f.Add included, so building the seeds once
// keeps that cost out of every execution.
//
//nolint:gochecknoglobals // computed once per fuzzing process.
var fuzzSeeds = sync.OnceValue(func() [][]byte {
	rng := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // deterministic seed data.

	random := make([]byte, 3000)
	for idx := range random {
		random[idx] = byte(rng.Uint32())
	}

	return [][]byte{
		nil,
		[]byte("x"),
		[]byte("tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nauthor A <a@b> 0 +0000\n\nmsg\n"),
		bytes.Repeat([]byte("the quick brown fox jumps over the lazy dog\n"), 100),
		bytes.Repeat([]byte{0}, 70000),
		random,
	}
})

// fuzzLevels are the compress/flate levels the seeds are encoded with, so
// that they hold stored, fixed and dynamic blocks.
func fuzzLevels() []int {
	return []int{
		stdflate.HuffmanOnly, stdflate.NoCompression, stdflate.BestSpeed,
		stdflate.DefaultCompression, stdflate.BestCompression,
	}
}

// seedStreams encodes every seed at every level of fuzzLevels with encode.
func seedStreams(encode func([]byte, int) []byte) [][]byte {
	streams := make([][]byte, 0, len(fuzzSeeds())*len(fuzzLevels()))

	for _, data := range fuzzSeeds() {
		for _, level := range fuzzLevels() {
			streams = append(streams, encode(data, level))
		}
	}

	return streams
}

//nolint:gochecknoglobals // computed once per fuzzing process.
var (
	deflateSeeds = sync.OnceValue(func() [][]byte { return seedStreams(deflate) })
	zlibSeeds    = sync.OnceValue(func() [][]byte { return seedStreams(zlibCompress) })
)

// fuzzBuffer returns one of the destination buffers the fuzz targets
// decode into, cleared. The buffers are shared by the executions of a
// fuzzing process, which run one at a time, so that every execution does
// not allocate megabytes.
func fuzzBuffer(idx int) []byte {
	buf := fuzzBuffers()[idx]
	clear(buf)

	return buf
}

//nolint:gochecknoglobals // shared by the executions of a fuzzing process.
var fuzzBuffers = sync.OnceValue(func() [3][]byte {
	return [3][]byte{make([]byte, fuzzMaxOutput), make([]byte, fuzzMaxOutput), make([]byte, fuzzMaxOutput)}
})

// deflate compresses data with compress/flate. It takes no testing.TB, so
// that seeds can be built from a *testing.F under OSS-Fuzz, whose testing.F
// does not implement testing.TB. Compressing into a buffer at a valid level
// cannot fail, so a failure panics.
func deflate(data []byte, level int) []byte {
	var buf bytes.Buffer

	writer, err := stdflate.NewWriter(&buf, level)
	if err != nil {
		panic(err)
	}

	writeClose(writer, data)

	return buf.Bytes()
}

// zlibCompress is deflate for zlib streams.
func zlibCompress(data []byte, level int) []byte {
	var buf bytes.Buffer

	writer, err := stdzlib.NewWriterLevel(&buf, level)
	if err != nil {
		panic(err)
	}

	writeClose(writer, data)

	return buf.Bytes()
}

func writeClose(writer io.WriteCloser, data []byte) {
	_, err := writer.Write(data)
	if err == nil {
		err = writer.Close()
	}

	if err != nil {
		panic(err)
	}
}

// oracle is what a reference decoder made of an input.
type oracle struct {
	err      error
	out      []byte
	consumed int
}

// decodeWith decodes src with a reference decoder reading from a
// bytes.Reader. compress/flate and compress/zlib read an io.ByteReader one
// byte at a time, so the bytes left in the reader tell how many the stream
// took. It reports false when the stream decodes to more than
// fuzzMaxOutput.
func decodeWith(src []byte, open func(io.Reader) (io.Reader, error)) (oracle, bool) {
	input := bytes.NewReader(src)

	zr, err := open(input)
	if err != nil {
		return oracle{err: err, out: nil, consumed: 0}, true
	}

	out, err := io.ReadAll(io.LimitReader(zr, fuzzMaxOutput+1))
	if len(out) > fuzzMaxOutput {
		return oracle{err: nil, out: nil, consumed: 0}, false
	}

	return oracle{err: err, out: out, consumed: len(src) - input.Len()}, true
}

func openFlate(src io.Reader) (io.Reader, error) {
	return stdflate.NewReader(src), nil
}

func openZlib(src io.Reader) (io.Reader, error) {
	return stdzlib.NewReader(src) //nolint:wrapcheck // compared against the oracle.
}

func checkAgainst(t *testing.T, want oracle, written, consumed int, err error, dst []byte) {
	t.Helper()

	if (err == nil) != (want.err == nil) {
		t.Fatalf("err = %v, reference err = %v", err, want.err)
	}

	if err != nil {
		return
	}

	if !bytes.Equal(dst[:written], want.out) {
		t.Fatalf("output differs from the reference decoder: %d vs %d bytes", written, len(want.out))
	}

	if consumed != want.consumed {
		t.Fatalf("consumed %d bytes, the reference decoder %d", consumed, want.consumed)
	}
}

// FuzzDecompress decodes arbitrary input as raw DEFLATE and compares the
// output, the bytes consumed and whether it fails with compress/flate.
func FuzzDecompress(f *testing.F) {
	for _, stream := range deflateSeeds() {
		f.Add(stream)
	}

	f.Fuzz(func(t *testing.T, src []byte) {
		want, ok := decodeWith(src, openFlate)
		if !ok {
			return
		}

		dst := fuzzBuffer(0)
		written, consumed, err := Decompress(dst, src)
		checkAgainst(t, want, written, consumed, err, dst)
	})
}

// FuzzDecompressZlib decodes arbitrary input as zlib and compares it with
// compress/zlib. A header or checksum that compress/zlib rejects must be
// rejected with the matching error.
//
// A stream that sets FDICT is rejected with ErrDictionary, as zlib does.
// compress/zlib instead decodes it without a dictionary when the
// dictionary ID is 1, the checksum of an empty dictionary, so the two are
// not compared on such streams.
func FuzzDecompressZlib(f *testing.F) {
	for _, stream := range zlibSeeds() {
		f.Add(stream)
	}

	f.Add([]byte{0x78, 0xbb, 0x00, 0x00, 0x00, 0x01, 0x03, 0x00})
	f.Add([]byte{0x78, 0x9c, 0x03, 0x00, 0x00, 0x00, 0x00, 0x02})

	f.Fuzz(func(t *testing.T, src []byte) {
		want, ok := decodeWith(src, openZlib)
		if !ok {
			return
		}

		dst := fuzzBuffer(0)
		written, consumed, err := DecompressZlib(dst, src)

		if errors.Is(err, ErrDictionary) {
			if len(src) < zlibHeaderSize || src[1]&zlibFlagDict == 0 {
				t.Fatalf("ErrDictionary for a header without FDICT: %x", src[:min(len(src), zlibHeaderSize)])
			}

			return
		}

		pairs := []struct{ ours, std error }{
			{ErrHeader, stdzlib.ErrHeader},
			{ErrChecksum, stdzlib.ErrChecksum},
		}
		for _, pair := range pairs {
			if errors.Is(want.err, pair.std) && !errors.Is(err, pair.ours) {
				t.Fatalf("err = %v, compress/zlib err = %v", err, want.err)
			}
		}

		checkAgainst(t, want, written, consumed, err, dst)
	})
}

// FuzzDecompressShortBuffer decodes a valid stream into a destination of
// arbitrary size. It must fail with ErrShortBuffer exactly when the output
// does not fit, without reporting more bytes than the destination holds.
func FuzzDecompressShortBuffer(f *testing.F) {
	for _, data := range fuzzSeeds() {
		size := uint32(len(data)) //nolint:gosec // the seeds are a few kilobytes.
		f.Add(data, uint8(6), size/2, false)
		f.Add(data, uint8(0), size, true)
	}

	f.Fuzz(func(t *testing.T, data []byte, level uint8, size uint32, zlib bool) {
		lvl := int(level%11) - 1
		if lvl < stdflate.NoCompression {
			lvl = stdflate.HuffmanOnly
		}

		src := deflate(data, lvl)
		decode := Decompress

		if zlib {
			src = zlibCompress(data, lvl)
			decode = DecompressZlib
		}

		dst := make([]byte, int(size)%(len(data)+2))
		written, consumed, err := decode(dst, src)

		if written > len(dst) {
			t.Fatalf("wrote %d bytes into %d", written, len(dst))
		}

		if len(dst) < len(data) {
			if !errors.Is(err, ErrShortBuffer) {
				t.Fatalf("%d bytes into %d: err = %v, want ErrShortBuffer", len(data), len(dst), err)
			}

			return
		}

		if err != nil {
			t.Fatalf("%d bytes into %d: %v", len(data), len(dst), err)
		}

		if !bytes.Equal(dst[:written], data) || consumed != len(src) {
			t.Fatalf("round trip: %d of %d bytes equal, consumed %d of %d", written, len(data), consumed, len(src))
		}
	})
}

// splitAt cuts data in two at cut, or at its end when cut is past it. Fuzz
// targets that need several byte strings take one and split it, because
// OSS-Fuzz converts seeds with several byte strings into inputs that split
// them evenly, which loses their structure.
func splitAt(data []byte, cut uint16) ([]byte, []byte) {
	at := min(int(cut), len(data))

	return data[:at], data[at:]
}

// FuzzDecompressorReuse decodes two inputs, the data before and after cut,
// with one Decompressor. The tables the first one leaves behind must not
// change how the second one decodes.
func FuzzDecompressorReuse(f *testing.F) {
	seeds := deflateSeeds()
	pairs := [][2][]byte{
		{seeds[len(seeds)-1], seeds[len(seeds)/2]},
		{seeds[len(seeds)-5], {0x05, 0xc0, 0x81}},
	}

	for _, pair := range pairs {
		cut := uint16(len(pair[0])) //nolint:gosec // the seeds are a few kilobytes.
		f.Add(append(bytes.Clone(pair[0]), pair[1]...), cut)
	}

	f.Fuzz(func(t *testing.T, data []byte, cut uint16) {
		first, second := splitAt(data, cut)

		reused := new(Decompressor)
		_, _, _ = reused.Decompress(fuzzBuffer(0), first)

		got := fuzzBuffer(1)
		gotWritten, gotConsumed, gotErr := reused.Decompress(got, second)

		want := fuzzBuffer(2)
		wantWritten, wantConsumed, wantErr := new(Decompressor).Decompress(want, second)

		if !errors.Is(gotErr, wantErr) || gotWritten != wantWritten || gotConsumed != wantConsumed {
			t.Fatalf("reused: (%d, %d, %v), fresh: (%d, %d, %v)",
				gotWritten, gotConsumed, gotErr, wantWritten, wantConsumed, wantErr)
		}

		if !bytes.Equal(got[:gotWritten], want[:wantWritten]) {
			t.Fatal("a reused Decompressor decoded different bytes")
		}
	})
}

// FuzzDecompressSmallDst decodes arbitrary input into a destination of
// arbitrary size, which reaches ErrShortBuffer and the match copies near the
// end of the destination with malformed streams too. It must never report
// more bytes than either buffer holds, and must decode as into a large
// destination whenever the output fits.
func FuzzDecompressSmallDst(f *testing.F) {
	for _, stream := range deflateSeeds() {
		f.Add(stream, uint16(len(stream)/2)) //nolint:gosec // seeds are a few kilobytes.
	}

	f.Fuzz(func(t *testing.T, src []byte, size uint16) {
		want := fuzzBuffer(0)
		wantWritten, wantConsumed, wantErr := Decompress(want, src)

		dst := fuzzBuffer(1)[:size]
		written, consumed, err := Decompress(dst, src)
		checkBounds(t, written, len(dst), consumed, len(src))

		if wantErr != nil || wantWritten > len(dst) {
			if err == nil {
				t.Fatalf("decoded into %d bytes, but needs %d or fails with %v", len(dst), wantWritten, wantErr)
			}

			return
		}

		if err != nil || written != wantWritten || consumed != wantConsumed || !bytes.Equal(dst[:written], want[:written]) {
			t.Fatalf("into %d bytes: (%d, %d, %v), into %d: (%d, %d, nil)",
				len(dst), written, consumed, err, fuzzMaxOutput, wantWritten, wantConsumed)
		}
	})
}

// checkBounds checks that a decoder reported no more bytes written or
// consumed than its buffers hold.
func checkBounds(t *testing.T, written, dstLen, consumed, srcLen int) {
	t.Helper()

	if written > dstLen || consumed > srcLen {
		t.Fatalf("wrote %d of %d bytes, consumed %d of %d", written, dstLen, consumed, srcLen)
	}
}
