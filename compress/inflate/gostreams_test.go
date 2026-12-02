// The test vectors in this file are taken from src/compress/flate in
// Go 1.27.1[1], and distributed under Go's licence[2], reproduced here:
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
// [1]: https://github.com/golang/go/tree/go1.27.1/src/compress/flate
// [2]: https://github.com/golang/go/blob/go1.27.1/LICENSE

package inflate_test

import (
	"bytes"
	stdflate "compress/flate"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	kflate "github.com/klauspost/compress/flate"

	"github.com/go-git/x/compress/inflate"
)

// goStreams are hand-crafted raw DEFLATE streams from TestStreams in
// compress/flate. A want of "fail" expects an error, otherwise want is the
// hex encoded output.
//
//nolint:gochecknoglobals,goconst // test vectors.
var goStreams = []struct {
	desc   string // Description of the stream
	stream string // Hexstring of the input DEFLATE stream
	want   string // Expected result. Use "fail" to expect failure
}{{
	"degenerate HCLenTree",
	"05e0010000000000100000000000000000000000000000000000000000000000" +
		"00000000000000000004",
	"fail",
}, {
	"complete HCLenTree, empty HLitTree, empty HDistTree",
	"05e0010400000000000000000000000000000000000000000000000000000000" +
		"00000000000000000010",
	"fail",
}, {
	"empty HCLenTree",
	"05e0010000000000000000000000000000000000000000000000000000000000" +
		"00000000000000000010",
	"fail",
}, {
	"complete HCLenTree, complete HLitTree, empty HDistTree, use missing HDist symbol",
	"000100feff000de0010400000000100000000000000000000000000000000000" +
		"0000000000000000000000000000002c",
	"fail",
}, {
	"complete HCLenTree, complete HLitTree, degenerate HDistTree, use missing HDist symbol",
	"000100feff000de0010000000000000000000000000000000000000000000000" +
		"00000000000000000610000000004070",
	"fail",
}, {
	"complete HCLenTree, empty HLitTree, empty HDistTree",
	"05e0010400000000100400000000000000000000000000000000000000000000" +
		"0000000000000000000000000008",
	"fail",
}, {
	"complete HCLenTree, empty HLitTree, degenerate HDistTree",
	"05e0010400000000100400000000000000000000000000000000000000000000" +
		"0000000000000000000800000008",
	"fail",
}, {
	"complete HCLenTree, degenerate HLitTree, degenerate HDistTree, use missing HLit symbol",
	"05e0010400000000100000000000000000000000000000000000000000000000" +
		"0000000000000000001c",
	"fail",
}, {
	"complete HCLenTree, complete HLitTree, too large HDistTree",
	"edff870500000000200400000000000000000000000000000000000000000000" +
		"000000000000000000080000000000000004",
	"fail",
}, {
	"complete HCLenTree, complete HLitTree, empty HDistTree, excessive repeater code",
	"edfd870500000000200400000000000000000000000000000000000000000000" +
		"000000000000000000e8b100",
	"fail",
}, {
	"complete HCLenTree, complete HLitTree, empty HDistTree of normal length 30",
	"05fd01240000000000f8ffffffffffffffffffffffffffffffffffffffffffff" +
		"ffffffffffffffffff07000000fe01",
	"",
}, {
	"complete HCLenTree, complete HLitTree, empty HDistTree of excessive length 31",
	"05fe01240000000000f8ffffffffffffffffffffffffffffffffffffffffffff" +
		"ffffffffffffffffff07000000fc03",
	"fail",
}, {
	"complete HCLenTree, over-subscribed HLitTree, empty HDistTree",
	"05e001240000000000fcffffffffffffffffffffffffffffffffffffffffffff" +
		"ffffffffffffffffff07f00f",
	"fail",
}, {
	"complete HCLenTree, under-subscribed HLitTree, empty HDistTree",
	"05e001240000000000fcffffffffffffffffffffffffffffffffffffffffffff" +
		"fffffffffcffffffff07f00f",
	"fail",
}, {
	"complete HCLenTree, complete HLitTree with single code, empty HDistTree",
	"05e001240000000000f8ffffffffffffffffffffffffffffffffffffffffffff" +
		"ffffffffffffffffff07f00f",
	"01",
}, {
	"complete HCLenTree, complete HLitTree with multiple codes, empty HDistTree",
	"05e301240000000000f8ffffffffffffffffffffffffffffffffffffffffffff" +
		"ffffffffffffffffff07807f",
	"01",
}, {
	"complete HCLenTree, complete HLitTree, degenerate HDistTree, use valid HDist symbol",
	"000100feff000de0010400000000100000000000000000000000000000000000" +
		"0000000000000000000000000000003c",
	"00000000",
}, {
	"complete HCLenTree, degenerate HLitTree, degenerate HDistTree",
	"05e0010400000000100000000000000000000000000000000000000000000000" +
		"0000000000000000000c",
	"",
}, {
	"complete HCLenTree, degenerate HLitTree, empty HDistTree",
	"05e0010400000000100000000000000000000000000000000000000000000000" +
		"00000000000000000004",
	"",
}, {
	"complete HCLenTree, complete HLitTree, empty HDistTree, spanning repeater code",
	"edfd870500000000200400000000000000000000000000000000000000000000" +
		"000000000000000000e8b000",
	"",
}, {
	"complete HCLenTree with length codes, complete HLitTree, empty HDistTree",
	"ede0010400000000100000000000000000000000000000000000000000000000" +
		"0000000000000000000400004000",
	"",
}, {
	"complete HCLenTree, complete HLitTree, degenerate HDistTree, use valid HLit symbol 284 with count 31",
	"000100feff00ede0010400000000100000000000000000000000000000000000" +
		"000000000000000000000000000000040000407f00",
	"0000000000000000000000000000000000000000000000000000000000000000" +
		"0000000000000000000000000000000000000000000000000000000000000000" +
		"0000000000000000000000000000000000000000000000000000000000000000" +
		"0000000000000000000000000000000000000000000000000000000000000000" +
		"0000000000000000000000000000000000000000000000000000000000000000" +
		"0000000000000000000000000000000000000000000000000000000000000000" +
		"0000000000000000000000000000000000000000000000000000000000000000" +
		"0000000000000000000000000000000000000000000000000000000000000000" +
		"000000",
}, {
	"complete HCLenTree, complete HLitTree, degenerate HDistTree, use valid HLit and HDist symbols",
	"0cc2010d00000082b0ac4aff0eb07d27060000ffff",
	"616263616263",
}, {
	"fixed block, use reserved symbol 287",
	"33180700",
	"fail",
}, {
	"raw block",
	"010100feff11",
	"11",
}, {
	"issue 10426 - over-subscribed HCLenTree causes a hang",
	"344c4a4e494d4b070000ff2e2eff2e2e2e2e2eff",
	"fail",
}, {
	"issue 11030 - empty HDistTree unexpectedly leads to error",
	"05c0070600000080400fff37a0ca",
	"",
}, {
	"issue 11033 - empty HDistTree unexpectedly leads to error",
	"050fb109c020cca5d017dcbca044881ee1034ec149c8980bbc413c2ab35be9dc" +
		"b1473449922449922411202306ee97b0383a521b4ffdcf3217f9f7d3adb701",
	"3130303634342068652e706870005d05355f7ed957ff084a90925d19e3ebc6d0" +
		"c6d7",
}}

func TestGoStreams(t *testing.T) {
	t.Parallel()

	for _, vector := range goStreams {
		t.Run(vector.desc, func(t *testing.T) {
			t.Parallel()

			src, err := hex.DecodeString(vector.stream)
			if err != nil {
				t.Fatal(err)
			}

			dst := make([]byte, 1<<16)
			written, consumed, err := inflate.Decompress(dst, src)

			if vector.want == "fail" {
				if err == nil {
					t.Fatalf("decoded %x, want an error", dst[:written])
				}

				return
			}

			if err != nil {
				t.Fatal(err)
			}

			if got := hex.EncodeToString(dst[:written]); got != vector.want {
				t.Fatalf("got %s, want %s", got, vector.want)
			}

			if consumed > len(src) {
				t.Fatalf("consumed %d of %d bytes", consumed, len(src))
			}
		})
	}
}

// TestGoTruncatedStreams cuts a stored-block stream from compress/flate at
// every length. Each prefix must fail with io.ErrUnexpectedEOF.
func TestGoTruncatedStreams(t *testing.T) {
	t.Parallel()

	const data = "\x00\f\x00\xf3\xffhello, world\x01\x00\x00\xff\xff"

	dst := make([]byte, 64)
	for cut := range len(data) - 1 {
		_, _, err := inflate.Decompress(dst, []byte(data[:cut]))
		if !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Errorf("cut at %d: err = %v, want io.ErrUnexpectedEOF", cut, err)
		}
	}
}

// TestGoNlitOutOfRange decodes the stream from compress/flate whose dynamic
// header declares 288 literal/length codes, more than DEFLATE allows.
func TestGoNlitOutOfRange(t *testing.T) {
	t.Parallel()

	src := []byte("\xfc\xfe\x36\xe7\x5e\x1c\xef\xb3\x55\x58\x77\xb6\x56\xb5\x43\xf4" +
		"\x6f\xf2\xd2\xe6\x3d\x99\xa0\x85\x8c\x48\xeb\xf8\xda\x83\x04\x2a" +
		"\x75\xc4\xf8\x0f\x12\x11\xb9\xb4\x4b\x09\xa0\xbe\x8b\x91\x4c")

	_, _, err := inflate.Decompress(make([]byte, 1<<16), src)
	if !errors.Is(err, inflate.ErrCorrupt) {
		t.Fatalf("err = %v, want ErrCorrupt", err)
	}
}

// goCompressTestdata returns the directory of Go's compress test data,
// src/compress under GOROOT. It skips the test when the Go installation
// does not include the sources.
func goCompressTestdata(t *testing.T) string {
	t.Helper()

	goroot := os.Getenv("GOROOT")
	if goroot == "" {
		out, err := exec.CommandContext(t.Context(), "go", "env", "GOROOT").Output()
		if err != nil {
			t.Skipf("cannot locate GOROOT: %v", err)
		}

		goroot = strings.TrimSpace(string(out))
	}

	dir := filepath.Join(goroot, "src", "compress")

	_, err := os.Stat(filepath.Join(dir, "flate", "testdata")) //nolint:gosec // GOROOT is trusted in tests.
	if err != nil {
		t.Skipf("Go sources are not installed: %v", err)
	}

	return dir
}

// TestGoGoldenStreams decodes the streams Go's Huffman encoder tests
// compare against, in src/compress/flate/testdata. They hold Huffman-only,
// dynamic, fixed and stored blocks, including codes of the maximum length,
// but end without a final block. Both decoders must decode the same bytes
// and then fail with io.ErrUnexpectedEOF at the same offset.
func TestGoGoldenStreams(t *testing.T) {
	t.Parallel()

	files, err := filepath.Glob(filepath.Join(goCompressTestdata(t), "flate", "testdata", "*"))
	if err != nil {
		t.Fatal(err)
	}

	for _, file := range files {
		if strings.HasSuffix(file, ".in") {
			continue
		}

		t.Run(filepath.Base(file), func(t *testing.T) {
			t.Parallel()

			src, err := os.ReadFile(file) //nolint:gosec // a file under GOROOT.
			if err != nil {
				t.Fatal(err)
			}

			want, wantErr := io.ReadAll(stdflate.NewReader(bytes.NewReader(src)))

			dst := make([]byte, len(want)+1<<10)
			written, _, err := inflate.Decompress(dst, src)

			if !errors.Is(wantErr, io.ErrUnexpectedEOF) || !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Fatalf("err = %v, compress/flate err = %v, want io.ErrUnexpectedEOF from both", err, wantErr)
			}

			if !bytes.Equal(dst[:written], want) {
				t.Fatalf("decoded %d bytes, compress/flate %d", written, len(want))
			}
		})
	}
}

// TestGoTextCorpus round trips Go's compress test inputs, the digits of e
// and pi, the Gettysburg address and the Huffman encoder inputs, through
// every compress/flate and klauspost/compress level.
func TestGoTextCorpus(t *testing.T) {
	t.Parallel()

	dir := goCompressTestdata(t)

	var files []string

	for _, pattern := range []string{"testdata/*.txt", "flate/testdata/*.in"} {
		matches, err := filepath.Glob(filepath.Join(dir, pattern))
		if err != nil {
			t.Fatal(err)
		}

		files = append(files, matches...)
	}

	if len(files) == 0 {
		t.Fatal("found no corpus files")
	}

	for _, file := range files {
		data, err := os.ReadFile(file) //nolint:gosec // a file under GOROOT.
		if err != nil {
			t.Fatal(err)
		}

		for level := stdflate.HuffmanOnly; level <= stdflate.BestCompression; level++ {
			checkRoundTrip(t, filepath.Base(file), data, func(w io.Writer) (io.WriteCloser, error) {
				return stdflate.NewWriter(w, level)
			})
			checkRoundTrip(t, filepath.Base(file), data, func(w io.Writer) (io.WriteCloser, error) {
				return kflate.NewWriter(w, level)
			})
		}
	}
}

func checkRoundTrip(t *testing.T, name string, data []byte, open func(io.Writer) (io.WriteCloser, error)) {
	t.Helper()

	var buf bytes.Buffer

	writer, err := open(&buf)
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

	written, consumed, err := inflate.Decompress(dst, buf.Bytes())
	if err != nil || written != len(data) || consumed != buf.Len() || !bytes.Equal(dst, data) {
		t.Fatalf("%s: written %d of %d, consumed %d of %d, err %v", name, written, len(data), consumed, buf.Len(), err)
	}
}
