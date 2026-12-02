package inflate_test

import (
	"bytes"
	stdflate "compress/flate"
	"encoding/binary"
	"io"
	"math/rand/v2"
	"strconv"
	"testing"

	fixtures "github.com/go-git/go-git-fixtures/v6"
	kflate "github.com/klauspost/compress/flate"
	kzlib "github.com/klauspost/compress/zlib"

	"github.com/go-git/x/compress/inflate"
)

// fixturePacks are Git packfiles that C Git compressed.
func fixturePacks() []string {
	return []string{
		"https://github.com/src-d/go-git.git",
		"https://github.com/spinnaker/spinnaker.git",
	}
}

func fixturePack(tb testing.TB, url string) []byte {
	tb.Helper()

	file, err := fixtures.ByURL(url).ByTag("packfile").One().Packfile()
	if err != nil {
		tb.Fatal(err)
	}

	defer func() { _ = file.Close() }()

	data, err := io.ReadAll(file)
	if err != nil {
		tb.Fatal(err)
	}

	return data
}

// stream is one zlib stream and the size it decompresses to.
type stream struct {
	src  []byte
	size int
}

// packStreams returns every zlib stream of a Git packfile, in pack order,
// with the size that each entry header declares. It checks every stream
// against klauspost/compress.
func packStreams(tb testing.TB, pack []byte) []stream {
	tb.Helper()

	const packHeaderSize = 12

	count := int(binary.BigEndian.Uint32(pack[8:packHeaderSize]))
	streams := make([]stream, 0, count)
	pos := packHeaderSize

	for range count {
		var size int

		pos, size = entryBody(pack, pos)

		dst := make([]byte, size)

		written, consumed, err := inflate.DecompressZlib(dst, pack[pos:])
		if err != nil || written != size {
			tb.Fatalf("object at %d: written=%d size=%d err=%v", pos, written, size, err)
		}

		zr, err := kzlib.NewReader(bytes.NewReader(pack[pos : pos+consumed]))
		if err != nil {
			tb.Fatal(err)
		}

		want, err := io.ReadAll(zr)
		if err != nil || !bytes.Equal(want, dst) {
			tb.Fatalf("object at %d differs from klauspost: %v", pos, err)
		}

		streams = append(streams, stream{src: pack[pos : pos+consumed], size: size})
		pos += consumed
	}

	return streams
}

// entryBody parses the pack entry header at pos. It returns where the
// entry's zlib stream starts and the size that the header declares.
func entryBody(pack []byte, pos int) (int, int) {
	const (
		ofsDelta    = 6
		refDelta    = 7
		hashSize    = 20
		typeShift   = 4
		typeMask    = 7
		sizeMask    = 0x0f
		moreBit     = 0x80
		varintMask  = 0x7f
		varintShift = 7
	)

	head := pack[pos]
	pos++

	objType := (head >> typeShift) & typeMask
	size := int(head & sizeMask)

	for shift := typeShift; head&moreBit != 0; shift += varintShift {
		head = pack[pos]
		pos++
		size |= int(head&varintMask) << shift
	}

	switch objType {
	case ofsDelta:
		for pack[pos]&moreBit != 0 {
			pos++
		}

		pos++
	case refDelta:
		pos += hashSize
	}

	return pos, size
}

type corpusEntry struct {
	name string
	data []byte
}

// corpus returns inputs whose compressed forms cover stored, fixed and
// dynamic blocks, short and long matches, and codewords long enough to
// need subtables.
func corpus(tb testing.TB) []corpusEntry {
	tb.Helper()

	rng := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // deterministic test data.

	random := make([]byte, 200<<10)
	for idx := range random {
		random[idx] = byte(rng.Uint32()) //nolint:gosec // keeps the low byte of a random value.
	}

	lowEntropy := make([]byte, 200<<10)
	for idx := range lowEntropy {
		lowEntropy[idx] = "abcd"[rng.IntN(4)]
	}

	var source []byte
	for _, strm := range packStreams(tb, fixturePack(tb, fixturePacks()[0])) {
		if len(source) >= 300<<10 {
			break
		}

		dst := make([]byte, strm.size)

		_, _, err := inflate.DecompressZlib(dst, strm.src)
		if err != nil {
			tb.Fatal(err)
		}

		source = append(source, dst...)
	}

	sizes := []int{1, 7, 8, 9, 63, 100, 257, 1000, 4096, 65535, 65536, 70000}
	entries := make([]corpusEntry, 0, len(sizes)+8)
	entries = append(entries, []corpusEntry{
		{name: "empty", data: nil},
		{name: "one", data: []byte{'x'}},
		{name: "zeros", data: make([]byte, 100<<10)},
		{name: "random", data: random},
		{name: "lowentropy", data: lowEntropy},
		{name: "objects", data: source},
		{name: "repeat", data: bytes.Repeat([]byte("the quick brown fox jumps over the lazy dog\n"), 3000)},
		{name: "runs", data: bytes.Repeat([]byte("aaaaaaaaaaaaaaaaaaabcabcabcabcabcabcxyzxyzxyzxyz12121212"), 2000)},
	}...)

	for _, size := range sizes {
		entries = append(entries, corpusEntry{name: "objects-" + strconv.Itoa(size), data: source[:size]})
	}

	return entries
}

type encoder struct {
	compress func(tb testing.TB, data []byte) []byte
	name     string
}

func encoders() []encoder {
	stdLevels := []int{stdflate.HuffmanOnly, 0, 1, 2, 4, 6, 9}
	kLevels := []int{kflate.HuffmanOnly, 1, 3, 5, 7, 9}
	encs := make([]encoder, 0, len(stdLevels)+len(kLevels))

	for _, level := range stdLevels {
		encs = append(encs, encoder{
			name: "std" + strconv.Itoa(level),
			compress: func(tb testing.TB, data []byte) []byte {
				tb.Helper()

				var buf bytes.Buffer

				zw, err := stdflate.NewWriter(&buf, level)
				if err != nil {
					tb.Fatal(err)
				}

				writeAll(tb, zw, data)

				return buf.Bytes()
			},
		})
	}

	for _, level := range kLevels {
		encs = append(encs, encoder{
			name: "klauspost" + strconv.Itoa(level),
			compress: func(tb testing.TB, data []byte) []byte {
				tb.Helper()

				var buf bytes.Buffer

				zw, err := kflate.NewWriter(&buf, level)
				if err != nil {
					tb.Fatal(err)
				}

				writeAll(tb, zw, data)

				return buf.Bytes()
			},
		})
	}

	return encs
}

type flushWriteCloser interface {
	io.WriteCloser
	Flush() error
}

// writeAll writes data in chunks with a flush between them, which puts
// stored, fixed and dynamic blocks in one stream.
func writeAll(tb testing.TB, writer flushWriteCloser, data []byte) {
	tb.Helper()

	const chunk = 30000

	for len(data) > 0 {
		chunkLen := min(len(data), chunk)

		_, err := writer.Write(data[:chunkLen])
		if err != nil {
			tb.Fatal(err)
		}

		data = data[chunkLen:]
		if len(data) == 0 {
			break
		}

		err = writer.Flush()
		if err != nil {
			tb.Fatal(err)
		}
	}

	err := writer.Close()
	if err != nil {
		tb.Fatal(err)
	}
}
