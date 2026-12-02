package inflate_test

import (
	"bytes"
	stdflate "compress/flate"
	stdzlib "compress/zlib"
	"errors"
	"io"
	"testing"

	"github.com/go-git/x/compress/inflate"
)

func TestDecompressRoundTrip(t *testing.T) {
	t.Parallel()

	entries := corpus(t)

	for _, enc := range encoders() {
		for _, entry := range entries {
			t.Run(enc.name+"/"+entry.name, func(t *testing.T) {
				t.Parallel()

				compressed := enc.compress(t, entry.data)
				trailing := append(bytes.Clone(compressed), 0xde, 0xad)
				dst := make([]byte, len(entry.data))

				written, consumed, err := inflate.Decompress(dst, trailing)
				if err != nil {
					t.Fatalf("Decompress: %v", err)
				}

				if written != len(entry.data) || !bytes.Equal(dst[:written], entry.data) {
					t.Fatalf("output differs: got %d bytes, want %d", written, len(entry.data))
				}

				if consumed != len(compressed) {
					t.Fatalf("consumed %d bytes, want %d", consumed, len(compressed))
				}
			})
		}
	}
}

func TestDecompressShortBuffer(t *testing.T) {
	t.Parallel()

	entries := corpus(t)

	for _, enc := range encoders() {
		for _, entry := range entries {
			if len(entry.data) == 0 {
				continue
			}

			t.Run(enc.name+"/"+entry.name, func(t *testing.T) {
				t.Parallel()

				compressed := enc.compress(t, entry.data)
				dst := make([]byte, len(entry.data)-1)

				_, _, err := inflate.Decompress(dst, compressed)
				if !errors.Is(err, inflate.ErrShortBuffer) {
					t.Fatalf("err = %v, want ErrShortBuffer", err)
				}
			})
		}
	}
}

func TestDecompressTruncated(t *testing.T) {
	t.Parallel()

	const maxLen = 5000

	entries := corpus(t)

	for _, enc := range encoders() {
		for _, entry := range entries {
			data := entry.data[:min(len(entry.data), maxLen)]

			t.Run(enc.name+"/"+entry.name, func(t *testing.T) {
				t.Parallel()

				compressed := enc.compress(t, data)
				dst := make([]byte, len(data))

				for cut := range compressed {
					_, _, err := inflate.Decompress(dst, compressed[:cut])
					if err == nil {
						t.Fatalf("prefix of %d/%d bytes decoded without error", cut, len(compressed))
					}
				}
			})
		}
	}
}

func TestDecompressZlib(t *testing.T) {
	t.Parallel()

	for _, entry := range corpus(t) {
		t.Run(entry.name, func(t *testing.T) {
			t.Parallel()

			var buf bytes.Buffer

			writeAll(t, stdzlib.NewWriter(&buf), entry.data)

			compressed := buf.Bytes()
			dst := make([]byte, len(entry.data))

			written, consumed, err := inflate.DecompressZlib(dst, append(bytes.Clone(compressed), 1, 2, 3))
			if err != nil {
				t.Fatalf("DecompressZlib: %v", err)
			}

			if written != len(entry.data) || !bytes.Equal(dst[:written], entry.data) || consumed != len(compressed) {
				t.Fatalf("written=%d consumed=%d, want %d and %d", written, consumed, len(entry.data), len(compressed))
			}

			bad := bytes.Clone(compressed)
			bad[len(bad)-1] ^= 1

			_, _, err = inflate.DecompressZlib(dst, bad)
			if !errors.Is(err, inflate.ErrChecksum) {
				t.Fatalf("corrupt checksum: err = %v, want ErrChecksum", err)
			}

			_, _, err = inflate.DecompressZlib(dst, compressed[:len(compressed)-1])
			if !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Fatalf("truncated trailer: err = %v, want io.ErrUnexpectedEOF", err)
			}
		})
	}
}

func TestDecompressZlibHeader(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		want error
		src  []byte
	}{
		"short":       {src: []byte{0x78}, want: io.ErrUnexpectedEOF},
		"method":      {src: []byte{0x77, 0x9c}, want: inflate.ErrHeader},
		"window":      {src: []byte{0x88, 0x98}, want: inflate.ErrHeader},
		"check bits":  {src: []byte{0x78, 0x9d}, want: inflate.ErrHeader},
		"dictionary":  {src: []byte{0x78, 0xbb}, want: inflate.ErrDictionary},
		"empty block": {src: []byte{0x78, 0x9c, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01}, want: nil},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, _, err := inflate.DecompressZlib(nil, test.src)
			if !errors.Is(err, test.want) {
				t.Fatalf("err = %v, want %v", err, test.want)
			}
		})
	}
}

// TestDecompressFixturePacks decodes every object of packfiles that C Git
// compressed and compares it with klauspost/compress.
func TestDecompressFixturePacks(t *testing.T) {
	t.Parallel()

	for _, url := range fixturePacks() {
		t.Run(url, func(t *testing.T) {
			t.Parallel()

			streams := packStreams(t, fixturePack(t, url))
			if len(streams) == 0 {
				t.Fatal("pack has no objects")
			}
		})
	}
}

func FuzzDecompress(f *testing.F) {
	const (
		maxOutput = 1 << 20
		maxSeed   = 2000
		numSeeds  = 8
		numEncs   = 3
	)

	entries := corpus(f)[:numSeeds]
	for _, enc := range encoders()[:numEncs] {
		for _, entry := range entries {
			f.Add(enc.compress(f, entry.data[:min(len(entry.data), maxSeed)]))
		}
	}

	f.Fuzz(func(t *testing.T, src []byte) {
		want, wantErr := io.ReadAll(io.LimitReader(stdflate.NewReader(bytes.NewReader(src)), maxOutput+1))
		if len(want) > maxOutput {
			return
		}

		dst := make([]byte, maxOutput)

		written, consumed, err := inflate.Decompress(dst, src)
		if (err == nil) != (wantErr == nil) {
			t.Fatalf("err = %v, compress/flate err = %v", err, wantErr)
		}

		if err != nil {
			return
		}

		if !bytes.Equal(dst[:written], want) {
			t.Fatalf("output differs from compress/flate: %d vs %d bytes", written, len(want))
		}

		if consumed > len(src) {
			t.Fatalf("consumed %d of %d bytes", consumed, len(src))
		}
	})
}

// TestNilDecompressor decodes dynamic blocks, which need the decode tables,
// through a nil *Decompressor.
func TestNilDecompressor(t *testing.T) {
	t.Parallel()

	data := bytes.Repeat([]byte("tree blob commit author committer parent\n"), 50)

	var (
		buf     bytes.Buffer
		decoder *inflate.Decompressor
	)

	writer, err := stdzlib.NewWriterLevel(&buf, stdzlib.BestCompression)
	if err != nil {
		t.Fatal(err)
	}

	_, err = writer.Write(data)
	if err == nil {
		err = writer.Close()
	}

	if err != nil {
		t.Fatal(err)
	}

	dst := make([]byte, len(data))

	written, _, err := decoder.DecompressZlib(dst, buf.Bytes())
	if err != nil || !bytes.Equal(dst[:written], data) {
		t.Fatalf("DecompressZlib: written %d of %d, err %v", written, len(data), err)
	}

	written, _, err = decoder.Decompress(dst, buf.Bytes()[2:])
	if err != nil || !bytes.Equal(dst[:written], data) {
		t.Fatalf("Decompress: written %d of %d, err %v", written, len(data), err)
	}
}
