//nolint:testpackage // OSS-Fuzz builds fuzz targets only from the package under test.
package zlib

import (
	"bytes"
	stdzlib "compress/zlib"
	"errors"
	"fmt"
	"io"
	"sync"
	"testing"
)

// The fuzz targets live in the package itself, not in zlib_test, so that
// OSS-Fuzz can build them. Its builder compiles the test files of the
// fuzzer's directory into the package under test.

// fuzzMaxOutput bounds the decoded size of an input. Larger outputs are
// skipped, so that an input of a few bytes cannot allocate gigabytes.
const fuzzMaxOutput = 1 << 20

// fuzzLevel maps a fuzzed byte to a valid compression level, HuffmanOnly
// to BestCompression.
func fuzzLevel(level uint8) int {
	return int(level%12) + HuffmanOnly
}

// plainReader hides io.ByteReader, so that the reader buffers its source.
type plainReader struct {
	io.Reader
}

// fuzzSource returns src as a reader that implements io.ByteReader, or one
// that does not, which makes the reader wrap it in a bufio.Reader.
func fuzzSource(src []byte, plain bool) io.Reader {
	if plain {
		return plainReader{bytes.NewReader(src)}
	}

	return bytes.NewReader(src)
}

// decoded is what a reader made of a stream.
type decoded struct {
	err error
	out []byte
}

// drain reads zr to the end, up to fuzzMaxOutput. It reports false when
// the stream holds more than that.
func drain(zr io.Reader, err error) (decoded, bool) {
	if err != nil {
		return decoded{err: err, out: nil}, true
	}

	out, err := io.ReadAll(io.LimitReader(zr, fuzzMaxOutput+1))
	if len(out) > fuzzMaxOutput {
		return decoded{err: nil, out: nil}, false
	}

	return decoded{err: err, out: out}, true
}

// mustDrain drains a reader of this package, which must not decode more
// than fuzzMaxOutput bytes, as every caller checks first that compress/zlib
// does not.
func mustDrain(t *testing.T, zr io.Reader, err error) decoded {
	t.Helper()

	got, fits := drain(zr, err)
	if !fits {
		t.Fatalf("decoded more than %d bytes, compress/zlib did not", fuzzMaxOutput)
	}

	return got
}

func decodeStd(src io.Reader, dict []byte) (decoded, bool) {
	zr, err := stdzlib.NewReaderDict(src, dict)

	return drain(zr, err)
}

// compare checks a decoded stream against compress/zlib, including the
// identity of the zlib errors, which this package shares with it.
func compare(t *testing.T, got, want decoded) {
	t.Helper()

	if (got.err == nil) != (want.err == nil) {
		t.Fatalf("err = %v, compress/zlib err = %v", got.err, want.err)
	}

	for _, sentinel := range []error{ErrChecksum, ErrDictionary, ErrHeader} {
		if errors.Is(want.err, sentinel) != errors.Is(got.err, sentinel) {
			t.Fatalf("err = %v, compress/zlib err = %v", got.err, want.err)
		}
	}

	if want.err == nil && !bytes.Equal(got.out, want.out) {
		t.Fatalf("decoded %d bytes, compress/zlib %d", len(got.out), len(want.out))
	}
}

// seedStreams caches the streams seedStream compresses, keyed by its
// arguments. OSS-Fuzz runs the body of a fuzz target for every input,
// f.Add included, so each seed is compressed once per fuzzing process.
//
//nolint:gochecknoglobals // shared by the executions of a fuzzing process.
var seedStreams sync.Map

// seedStream compresses data with compress/zlib. It takes no testing.TB,
// so that seeds can be built from a *testing.F under OSS-Fuzz, whose
// testing.F does not implement testing.TB. Compressing into a buffer at a
// valid level cannot fail, so a failure panics.
func seedStream(data, dict []byte, level int) []byte {
	key := fmt.Sprintf("%d|%x|%x", level, dict, data)
	if stream, ok := seedStreams.Load(key); ok {
		return stream.([]byte) //nolint:forcetypeassert // the map only holds []byte.
	}

	var buf bytes.Buffer

	writer, err := stdzlib.NewWriterLevelDict(&buf, level, dict)
	if err != nil {
		panic(err)
	}

	_, err = writer.Write(data)
	if err == nil {
		err = writer.Close()
	}

	if err != nil {
		panic(err)
	}

	// Capping the capacity makes appending to a seed copy it, rather than
	// write into the cached stream.
	stream := buf.Bytes()[:buf.Len():buf.Len()]
	seedStreams.Store(key, stream)

	return stream
}

// FuzzReader decodes arbitrary input and compares it with compress/zlib.
// When the source is an io.ByteReader, the reader must also stop exactly at
// the end of the stream, as go-git's packfile scanner relies on that.
func FuzzReader(f *testing.F) {
	text := bytes.Repeat([]byte("tree blob commit author\n"), 40)

	f.Add([]byte{0x78, 0x9c, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01}, false)
	f.Add(seedStream(text, nil, 6), false)
	f.Add(append(seedStream(text, nil, 0), "TRAILER"...), false)
	f.Add(seedStream(text, nil, 9), true)

	f.Fuzz(func(t *testing.T, src []byte, plain bool) {
		stdSrc := bytes.NewReader(src)

		want, fits := decodeStd(stdSrc, nil)
		if !fits {
			return
		}

		ourSrc := fuzzSource(src, plain)
		reader, err := NewReader(ourSrc)
		compare(t, mustDrain(t, reader, err), want)

		if byteReader, isBytes := ourSrc.(*bytes.Reader); isBytes && want.err == nil && byteReader.Len() != stdSrc.Len() {
			t.Fatalf("left %d bytes after the stream, compress/zlib left %d", byteReader.Len(), stdSrc.Len())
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

// joined returns its arguments as one byte string, with the lengths of all
// but the last, as fuzz targets that use splitAt take them.
func joined(parts ...[]byte) ([]byte, []uint16) {
	var data []byte

	cuts := make([]uint16, 0, len(parts)-1)
	for idx, part := range parts {
		data = append(data, part...)

		if idx < len(parts)-1 {
			cuts = append(cuts, uint16(len(part))) //nolint:gosec // the seeds are a few kilobytes.
		}
	}

	return data, cuts
}

// FuzzReaderDict decodes the stream before srcLen with the preset
// dictionary after it.
func FuzzReaderDict(f *testing.F) {
	dict := []byte("tree blob commit author committer parent")
	text := []byte("commit tree parent author committer blob")

	for _, seed := range [][2][]byte{
		{seedStream(text, dict, 6), dict},
		{seedStream(text, dict, 9), []byte("another dictionary")},
		{seedStream(text, nil, 6), dict},
	} {
		data, cuts := joined(seed[0], seed[1])
		f.Add(data, cuts[0], false)
	}

	f.Fuzz(func(t *testing.T, data []byte, srcLen uint16, plain bool) {
		src, dict := splitAt(data, srcLen)

		want, fits := decodeStd(bytes.NewReader(src), dict)
		if !fits {
			return
		}

		reader, err := NewReaderDict(fuzzSource(src, plain), dict)
		compare(t, mustDrain(t, reader, err), want)
	})
}

// FuzzReaderReset reads the first stream, resets the reader to the second
// with the dictionary after it, and compares the second stream with a fresh
// compress/zlib reader. A reset must not carry anything over from the first
// stream or its source.
func FuzzReaderReset(f *testing.F) {
	dict := []byte("tree blob commit")
	first := seedStream(bytes.Repeat([]byte("abc"), 500), nil, 9)

	for _, seed := range []struct {
		second, dict []byte
		plain        [2]bool
	}{
		{seedStream([]byte("tree blob"), nil, 1), nil, [2]bool{false, true}},
		{seedStream([]byte("blob commit tree"), dict, 6), dict, [2]bool{true, false}},
		{[]byte{0x78, 0x9c}, nil, [2]bool{true, true}},
	} {
		data, cuts := joined(first, seed.second, seed.dict)
		f.Add(data, cuts[0], cuts[1], seed.plain[0], seed.plain[1])
	}

	f.Fuzz(func(t *testing.T, data []byte, firstLen, secondLen uint16, plainFirst, plainSecond bool) {
		first, rest := splitAt(data, firstLen)
		second, dict := splitAt(rest, secondLen)

		reader, err := newReader(fuzzSource(first, plainFirst), nil)
		if err != nil {
			return
		}

		_, _ = io.Copy(io.Discard, io.LimitReader(reader, fuzzMaxOutput))

		want, fits := decodeStd(bytes.NewReader(second), dict)
		if !fits {
			return
		}

		err = reader.Reset(fuzzSource(second, plainSecond), dict)
		compare(t, mustDrain(t, reader, err), want)
	})
}

// writeStream writes data to writer as one stream, split at cut and flushed
// there when flush is set.
func writeStream(t *testing.T, writer *Writer, data []byte, cut int, flush bool) {
	t.Helper()

	_, err := writer.Write(data[:cut])
	if err != nil {
		t.Fatal(err)
	}

	if flush {
		err = writer.Flush()
		if err != nil {
			t.Fatal(err)
		}
	}

	_, err = writer.Write(data[cut:])
	if err != nil {
		t.Fatal(err)
	}

	err = writer.Close()
	if err != nil {
		t.Fatal(err)
	}
}

// FuzzWriter compresses arbitrary input with a preset dictionary, an
// optional flush in the middle and a reset between two streams. Both
// streams must decode with compress/zlib and with this package.
func FuzzWriter(f *testing.F) {
	f.Add([]byte("hello world"), []byte(nil), uint8(8), uint16(5), true)
	f.Add(bytes.Repeat([]byte{0xff}, 6000), []byte("dictionary"), uint8(3), uint16(4000), false)
	f.Add([]byte{}, []byte{}, uint8(0), uint16(0), true)

	f.Fuzz(func(t *testing.T, data, dict []byte, level uint8, split uint16, flush bool) {
		var first, second bytes.Buffer

		writer, err := NewWriterLevelDict(&first, fuzzLevel(level), dict)
		if err != nil {
			t.Fatal(err)
		}

		cut := min(int(split), len(data))
		writeStream(t, writer, data, cut, flush)
		writer.Reset(&second)
		writeStream(t, writer, data, cut, flush)

		for name, stream := range map[string][]byte{"first": first.Bytes(), "after Reset": second.Bytes()} {
			want, _ := decodeStd(bytes.NewReader(stream), dict)
			if want.err != nil || !bytes.Equal(want.out, data) {
				t.Fatalf("%s stream: compress/zlib err = %v, equal = %v", name, want.err, bytes.Equal(want.out, data))
			}

			reader, err := NewReaderDict(bytes.NewReader(stream), dict)

			got := mustDrain(t, reader, err)
			if got.err != nil || !bytes.Equal(got.out, data) {
				t.Fatalf("%s stream: err = %v, equal = %v", name, got.err, bytes.Equal(got.out, data))
			}
		}
	})
}
