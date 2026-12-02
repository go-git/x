package zlib_test

import (
	"bufio"
	"bytes"
	stdflate "compress/flate"
	stdzlib "compress/zlib"
	"encoding/hex"
	"errors"
	"io"
	"math/rand/v2"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	gitzlib "github.com/go-git/go-git/v6/x/plugin/zlib"

	"github.com/go-git/x/plugin/zlib"
)

func sampleData(size int) []byte {
	//nolint:gosec // deterministic test data, not security sensitive.
	rng := rand.New(rand.NewPCG(uint64(size), 1))
	words := strings.Fields("package func return if err != nil { } import fmt io bytes tree blob commit author")

	var buf bytes.Buffer
	for buf.Len() < size {
		buf.WriteString(words[rng.IntN(len(words))])

		if rng.IntN(8) == 0 {
			buf.WriteByte('\n')
		} else {
			buf.WriteByte(' ')
		}
	}

	return append([]byte{}, buf.Bytes()[:size]...)
}

func stdCompress(tb testing.TB, data, dict []byte, level int) []byte {
	tb.Helper()

	var buf bytes.Buffer

	zwriter, err := stdzlib.NewWriterLevelDict(&buf, level, dict)
	require.NoError(tb, err)
	writeAndClose(tb, zwriter, data)

	return buf.Bytes()
}

func compress(tb testing.TB, data, dict []byte, level int) []byte {
	tb.Helper()

	var buf bytes.Buffer

	zwriter, err := zlib.NewWriterLevelDict(&buf, level, dict)
	require.NoError(tb, err)
	writeAndClose(tb, zwriter, data)

	return buf.Bytes()
}

func writeAndClose(tb testing.TB, zwriter io.WriteCloser, data []byte) {
	tb.Helper()

	_, err := zwriter.Write(data)
	require.NoError(tb, err)
	require.NoError(tb, zwriter.Close())
}

//nolint:wrapcheck // errors are compared with errors.Is against the oracle.
func readAll(input []byte) ([]byte, error) {
	zreader, err := zlib.NewReader(bytes.NewReader(input))
	if err != nil {
		return nil, err
	}

	return io.ReadAll(zreader)
}

//nolint:wrapcheck // errors are compared with errors.Is against the oracle.
func readAllStd(input []byte) ([]byte, error) {
	zreader, err := stdzlib.NewReader(bytes.NewReader(input))
	if err != nil {
		return nil, err
	}

	return io.ReadAll(zreader)
}

func testSizes() []int {
	return []int{0, 1, 63, 64, 1000, 5552, 70000, 1 << 20}
}

func TestWriterInteropWithStdlib(t *testing.T) {
	t.Parallel()

	levels := []int{zlib.HuffmanOnly, zlib.DefaultCompression, zlib.NoCompression, zlib.BestSpeed, 5, zlib.BestCompression}
	for _, level := range levels {
		for _, size := range testSizes() {
			data := sampleData(size)

			got, err := readAllStd(compress(t, data, nil, level))
			require.NoError(t, err, "level %d size %d", level, size)
			require.Equal(t, data, got, "level %d size %d", level, size)
		}
	}
}

func TestReaderInteropWithStdlib(t *testing.T) {
	t.Parallel()

	for _, size := range testSizes() {
		data := sampleData(size)

		zreader, err := zlib.NewReader(bytes.NewReader(stdCompress(t, data, nil, stdzlib.DefaultCompression)))
		require.NoError(t, err, "size %d", size)

		got, err := io.ReadAll(zreader)
		require.NoError(t, err, "size %d", size)
		require.Equal(t, data, got, "size %d", size)
		require.NoError(t, zreader.Close(), "size %d", size)
	}
}

// The header must match compress/zlib so that output stays byte-identical
// in its framing to what git and go-git have historically produced.
func TestWriterHeaderMatchesStdlib(t *testing.T) {
	t.Parallel()

	for level := zlib.HuffmanOnly; level <= zlib.BestCompression; level++ {
		for _, dict := range [][]byte{nil, []byte("dictionary")} {
			headerSize := 2
			if dict != nil {
				headerSize = 6
			}

			ours := compress(t, nil, dict, level)
			std := stdCompress(t, nil, dict, level)
			assert.Equal(t, std[:headerSize], ours[:headerSize], "level %d dict %v", level, dict != nil)
		}
	}
}

func TestDictionary(t *testing.T) {
	t.Parallel()

	dict := []byte("package func return import")
	data := sampleData(4096)

	zreader, err := zlib.NewReaderDict(bytes.NewReader(stdCompress(t, data, dict, 6)), dict)
	require.NoError(t, err)

	got, err := io.ReadAll(zreader)
	require.NoError(t, err)
	require.Equal(t, data, got)

	stdreader, err := stdzlib.NewReaderDict(bytes.NewReader(compress(t, data, dict, 6)), dict)
	require.NoError(t, err)

	got, err = io.ReadAll(stdreader)
	require.NoError(t, err)
	require.Equal(t, data, got)

	_, err = zlib.NewReaderDict(bytes.NewReader(stdCompress(t, data, dict, 6)), []byte("other"))
	require.ErrorIs(t, err, zlib.ErrDictionary)

	_, err = zlib.NewReader(bytes.NewReader(stdCompress(t, data, dict, 6)))
	require.ErrorIs(t, err, zlib.ErrDictionary)
}

// TestReaderRejectsMissingEndOfBlock decodes a stream whose dynamic block
// has no end-of-block code, followed by zero bytes and a trailer that
// matches what a lenient decoder makes of them. RFC 1951 requires the code,
// and compress/zlib and C zlib reject the stream. klauspost/compress before
// v1.20.5 accepted it.
func TestReaderRejectsMissingEndOfBlock(t *testing.T) {
	t.Parallel()

	stream, err := hex.DecodeString("780104c081000000000010ffd5005830" +
		"000000000000000000000000000000000000000000000000000000000000000000000000" +
		"3000170001")
	require.NoError(t, err)

	_, wantErr := readAllStd(stream)
	require.Error(t, wantErr)

	zreader, err := zlib.NewReader(bytes.NewReader(stream))
	require.NoError(t, err)

	_, err = io.ReadAll(zreader)
	require.Error(t, err)
}

func TestReaderErrors(t *testing.T) {
	t.Parallel()

	valid := stdCompress(t, sampleData(1000), nil, 6)

	corruptTrailer := bytes.Clone(valid)
	corruptTrailer[len(corruptTrailer)-1] ^= 0xff

	tests := []struct {
		wantErr error
		name    string
		input   []byte
	}{
		{io.ErrUnexpectedEOF, "empty", nil},
		{io.ErrUnexpectedEOF, "one byte", valid[:1]},
		{zlib.ErrHeader, "bad method", []byte{0x79, 0x18}},
		{zlib.ErrHeader, "bad check bits", []byte{0x78, 0x9d}},
		{zlib.ErrHeader, "window too large", []byte{0x88, 0x1c}},
		{zlib.ErrChecksum, "bad checksum", corruptTrailer},
		{io.ErrUnexpectedEOF, "truncated trailer", valid[:len(valid)-2]},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			_, err := readAll(test.input)
			require.ErrorIs(t, err, test.wantErr)
		})
	}
}

// go-git reads objects back to back from a packfile through a
// bufio.Reader, so a reader given an io.ByteReader must not consume any
// byte past the end of its zlib stream.
func TestReaderDoesNotOverRead(t *testing.T) {
	t.Parallel()

	first, second := sampleData(3000), sampleData(500)

	var stream bytes.Buffer
	stream.Write(stdCompress(t, first, nil, 6))
	stream.Write(stdCompress(t, second, nil, 6))
	stream.WriteString("TRAILER")

	src := bufio.NewReader(&stream)

	zreader, err := zlib.NewReader(src)
	require.NoError(t, err)

	got, err := io.ReadAll(zreader)
	require.NoError(t, err)
	require.Equal(t, first, got)
	require.NoError(t, zreader.Close())

	resetter, ok := zreader.(zlib.Resetter)
	require.True(t, ok)
	require.NoError(t, resetter.Reset(src, nil))

	got, err = io.ReadAll(zreader)
	require.NoError(t, err)
	require.Equal(t, second, got)
	require.NoError(t, zreader.Close())

	rest, err := io.ReadAll(src)
	require.NoError(t, err)
	require.Equal(t, "TRAILER", string(rest))
}

type plainReader struct {
	io.Reader
}

// readFromPlainReader returns a reader that has consumed a stream from a
// source without io.ByteReader, and a channel that is closed once that
// source is garbage collected.
func readFromPlainReader(t *testing.T) (io.ReadCloser, chan struct{}) {
	t.Helper()

	src := &plainReader{bytes.NewReader(compress(t, sampleData(100), nil, zlib.BestSpeed))}
	released := make(chan struct{})
	runtime.AddCleanup(src, func(ch chan struct{}) { close(ch) }, released)

	zreader, err := zlib.NewReader(src)
	require.NoError(t, err)

	_, err = io.ReadAll(zreader)
	require.NoError(t, err)

	return zreader, released
}

func TestReaderResetReleasesBufferedSource(t *testing.T) {
	t.Parallel()

	zreader, released := readFromPlainReader(t)

	second := sampleData(200)
	resetter, ok := zreader.(zlib.Resetter)
	require.True(t, ok)
	require.NoError(t, resetter.Reset(bytes.NewReader(compress(t, second, nil, zlib.BestSpeed)), nil))

	deadline := time.After(5 * time.Second)

	for collected := false; !collected; {
		runtime.GC()

		select {
		case <-released:
			collected = true
		case <-deadline:
			require.FailNow(t, "the reader still references the previous source after Reset")
		case <-time.After(10 * time.Millisecond):
		}
	}

	got, err := io.ReadAll(zreader)
	require.NoError(t, err)
	require.Equal(t, second, got)
}

func TestWriterUseAfterClose(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer

	zwriter := zlib.NewWriter(&buf)
	writeAndClose(t, zwriter, []byte("hello"))

	closed := buf.Len()

	require.NoError(t, zwriter.Close())
	require.Error(t, zwriter.Flush())

	written, err := zwriter.Write([]byte("more"))
	require.Error(t, err)
	assert.Zero(t, written)
	assert.Equal(t, closed, buf.Len(), "wrote to the destination after Close")

	got, err := readAllStd(buf.Bytes())
	require.NoError(t, err)
	assert.Equal(t, "hello", string(got))

	var next bytes.Buffer

	zwriter.Reset(&next)
	writeAndClose(t, zwriter, []byte("again"))

	got, err = readAllStd(next.Bytes())
	require.NoError(t, err)
	assert.Equal(t, "again", string(got))
}

var errDestination = errors.New("destination failed")

type failingWriter struct {
	err error
}

func (w failingWriter) Write([]byte) (int, error) {
	return 0, w.err
}

// compress/zlib returns the error of the destination as is, so callers may
// compare it with ==.
func TestWriterReturnsDestinationErrors(t *testing.T) {
	t.Parallel()

	for _, dict := range [][]byte{nil, []byte("dictionary")} {
		zwriter, err := zlib.NewWriterLevelDict(failingWriter{err: errDestination}, zlib.DefaultCompression, dict)
		require.NoError(t, err)

		_, err = zwriter.Write([]byte("data"))
		assert.Equal(t, errDestination, err, "the error must not be wrapped")
	}
}

// compress/zlib reports corrupt input as a compress/flate.CorruptInputError,
// which klauspost/compress aliases.
func TestReaderCorruptInputError(t *testing.T) {
	t.Parallel()

	corrupt := []byte{0x78, 0x9c, 0x06}

	for name, read := range map[string]func([]byte) ([]byte, error){"compress/zlib": readAllStd, "zlib": readAll} {
		_, err := read(corrupt)

		var corruptErr stdflate.CorruptInputError
		assert.ErrorAs(t, err, &corruptErr, name)
	}
}

// packfile.Encoder closes the writer after each object and then calls
// Reset to reuse it for the next one.
func TestWriterResetAfterClose(t *testing.T) {
	t.Parallel()

	zwriter, err := zlib.NewWriterLevel(io.Discard, zlib.BestSpeed)
	require.NoError(t, err)

	for entry, size := range []int{100, 70000, 0, 5000} {
		data := sampleData(size)

		var buf bytes.Buffer
		zwriter.Reset(&buf)
		writeAndClose(t, zwriter, data)

		got, err := readAllStd(buf.Bytes())
		require.NoError(t, err, "entry %d", entry)
		require.Equal(t, data, got, "entry %d", entry)
	}
}

func TestWriterFlush(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer

	zwriter := zlib.NewWriter(&buf)
	_, err := zwriter.Write([]byte("hello "))
	require.NoError(t, err)
	require.NoError(t, zwriter.Flush())

	// After a sync flush, everything written so far is decodable.
	zreader, err := stdzlib.NewReader(bytes.NewReader(buf.Bytes()))
	require.NoError(t, err)

	got := make([]byte, 6)
	_, err = io.ReadFull(zreader, got)
	require.NoError(t, err)
	require.Equal(t, "hello ", string(got))

	writeAndClose(t, zwriter, []byte("world"))

	all, err := readAllStd(buf.Bytes())
	require.NoError(t, err)
	require.Equal(t, "hello world", string(all))
}

func TestInvalidLevel(t *testing.T) {
	t.Parallel()

	for _, level := range []int{-3, 10} {
		_, err := zlib.NewWriterLevel(io.Discard, level)
		require.ErrorIs(t, err, zlib.ErrLevel, "level %d", level)
	}
}

func TestErrorsMatchStdlib(t *testing.T) {
	t.Parallel()

	require.ErrorIs(t, zlib.ErrChecksum, stdzlib.ErrChecksum)
	require.ErrorIs(t, zlib.ErrDictionary, stdzlib.ErrDictionary)
	require.ErrorIs(t, zlib.ErrHeader, stdzlib.ErrHeader)
}

// A failed constructor must return a nil interface, not one holding a nil
// pointer, so that callers guarding Close with a nil check do not panic.
func TestNewReaderReturnsNilOnError(t *testing.T) {
	t.Parallel()

	badHeader := []byte{0x79, 0x18}

	zreader, err := zlib.NewReader(bytes.NewReader(badHeader))
	require.ErrorIs(t, err, zlib.ErrHeader)
	require.Nil(t, zreader)

	zreader, err = zlib.NewReaderDict(bytes.NewReader(badHeader), []byte("dict"))
	require.ErrorIs(t, err, zlib.ErrHeader)
	require.Nil(t, zreader)

	preader, err := zlib.NewProvider().NewReader(bytes.NewReader(badHeader))
	require.ErrorIs(t, err, zlib.ErrHeader)
	require.Nil(t, preader)
}

func TestProviderSatisfiesGoGitContract(t *testing.T) {
	t.Parallel()

	provider := zlib.NewProvider()
	require.NoError(t, gitzlib.ValidateProvider(provider))

	data := sampleData(10000)

	var buf bytes.Buffer
	writeAndClose(t, provider.NewWriter(&buf), data)

	zreader, err := provider.NewReader(bytes.NewReader(buf.Bytes()))
	require.NoError(t, err)

	got, err := io.ReadAll(zreader)
	require.NoError(t, err)
	require.Equal(t, data, got)
	require.NoError(t, zreader.Close())

	require.NoError(t, zreader.Reset(bytes.NewReader(buf.Bytes()), nil))

	got, err = io.ReadAll(zreader)
	require.NoError(t, err)
	require.Equal(t, data, got)
}

// FuzzReader feeds arbitrary bytes to both readers. compress/zlib is the
// oracle: output and success must match, and so must the zlib errors.
// Other error values may differ, because the deflate decoders report
// malformed data differently.
func FuzzReader(f *testing.F) {
	f.Add([]byte{0x78, 0x9c, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01})
	f.Add(stdCompress(f, sampleData(300), nil, 6))
	f.Add(stdCompress(f, sampleData(70), nil, 0))

	f.Fuzz(func(t *testing.T, input []byte) {
		want, wantErr := readAllStd(input)
		got, gotErr := readAll(input)

		if (wantErr == nil) != (gotErr == nil) {
			t.Fatalf("error mismatch: got %v, stdlib %v", gotErr, wantErr)
		}

		if wantErr == nil && !bytes.Equal(got, want) {
			t.Fatalf("output mismatch: got %d bytes, stdlib %d bytes", len(got), len(want))
		}

		for _, zlibErr := range []error{stdzlib.ErrChecksum, stdzlib.ErrDictionary, stdzlib.ErrHeader} {
			if errors.Is(wantErr, zlibErr) && !errors.Is(gotErr, zlibErr) {
				t.Fatalf("got %v, stdlib %v", gotErr, wantErr)
			}
		}
	})
}

// FuzzRoundTrip compresses arbitrary input at an arbitrary level, then
// checks that both compress/zlib and this package decode it.
func FuzzRoundTrip(f *testing.F) {
	f.Add([]byte("hello world"), uint8(8))
	f.Add(bytes.Repeat([]byte{0xff}, 6000), uint8(3))
	f.Add([]byte{}, uint8(0))

	f.Fuzz(func(t *testing.T, data []byte, level uint8) {
		compressed := compress(t, data, nil, int(level%12)-2)

		got, err := readAllStd(compressed)
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("stdlib decode: err=%v equal=%v", err, bytes.Equal(got, data))
		}

		got, err = readAll(compressed)
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("decode: err=%v equal=%v", err, bytes.Equal(got, data))
		}
	})
}
