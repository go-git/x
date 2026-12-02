// The test vectors in this file are taken from test/infcover.c in zlib at
// commit fc3dc8a7c0cba1550bfeb4b815cac87c8f6fe70a[1]. The tests around
// them are not part of zlib. zlib is distributed under this licence:
//
// Copyright (C) 2011, 2016, 2024 Mark Adler
//
// This software is provided 'as-is', without any express or implied
// warranty. In no event will the authors be held liable for any damages
// arising from the use of this software.
//
// Permission is granted to anyone to use this software for any purpose,
// including commercial applications, and to alter it and redistribute it
// freely, subject to the following restrictions:
//
//  1. The origin of this software must not be misrepresented. You must not
//     claim that you wrote the original software. If you use this software
//     in a product, an acknowledgment in the product documentation would be
//     appreciated but is not required.
//  2. Altered source versions must be plainly marked as such, and must not
//     be misrepresented as being the original software.
//  3. This notice may not be removed or altered from any source
//     distribution.
//
// [1]: https://github.com/madler/zlib/blob/fc3dc8a7c0cba1550bfeb4b815cac87c8f6fe70a/test/infcover.c

package inflate_test

import (
	"bytes"
	stdflate "compress/flate"
	stdzlib "compress/zlib"
	"encoding/hex"
	"errors"
	"io"
	"testing"

	"github.com/go-git/x/compress/inflate"
)

// infcoverVectors are the streams zlib's inflate coverage test decodes,
// without the gzip ones. window is the windowBits zlib decodes with: a
// negative one for raw DEFLATE, otherwise a zlib stream. result is what
// zlib returns: try0 and try1 come from its try function, which decodes raw
// DEFLATE with a 32 KiB window and expects no data error or a data error.
//
//nolint:gochecknoglobals,goconst,lll // test vectors.
var infcoverVectors = []struct {
	desc   string
	stream string
	result string
	window int
}{
	{"force window allocation", "6300", "Z_OK", -15},
	{"force window replacement", "631805", "Z_OK", -8},
	{"force split window update", "63186830d00000", "Z_OK", -8},
	{"use fixed blocks", "0300", "Z_STREAM_END", -15},
	{"bad zlib method", "7785", "Z_DATA_ERROR", 15},
	{"set window size from header", "0899", "Z_OK", 0},
	{"bad zlib window size", "789c", "Z_DATA_ERROR", 8},
	{"check adler32", "789c63000000010001", "Z_STREAM_END", 15},
	{"bad zlib header check", "7890", "Z_DATA_ERROR", 47},
	{"need dictionary", "08b800000001", "Z_NEED_DICT", 8},
	{"compute adler32", "789c6300", "Z_OK", 15},
	{"invalid stored block lengths", "0000000000", "try1", -15},
	{"fixed", "0300", "try0", -15},
	{"invalid block type", "06", "try1", -15},
	{"stored", "010100feff00", "try0", -15},
	{"too many length or distance symbols", "fc0000", "try1", -15},
	{"invalid code lengths set", "0400feff", "try1", -15},
	{"invalid bit length repeat", "0400244900", "try1", -15},
	{"invalid bit length repeat", "040024e9ffff", "try1", -15},
	{"invalid code -- missing end-of-block", "040024e9ff6d", "try1", -15},
	{"invalid literal/lengths set", "048049922449922471ffff931100", "try1", -15},
	{"invalid distances set", "04804992244992240fb4ffffc384", "try1", -15},
	{"invalid literal/length code", "04c0810800000000207feb0b0000", "try1", -15},
	{"invalid distance code", "027effff", "try1", -15},
	{"invalid distance too far back", "0cc081000000000090ff6b0400", "try1", -15},
	{"pull 17", "05c0210d00000080b0fe6d2f916c", "try0", -15},
	{"long code", "05e0819124cbb22c49e20f2e8b9a47569ffbfeecd2ff1f", "try0", -15},
	{"length extra", "edc001010000004020ff571b422c4f", "try0", -15},
	{"long distance and extra", "edcfc1b12c4710c430fa6f351d0182593dfbbe2e2afc0f0c", "try0", -15},
	{"window end", "edc0810000000080a0fda917a9000000000000000000000000000000000000000000000000000000000000000006", "try0", -15},
	{"inflate_fast TYPE return", "02082080000300", "Z_STREAM_END", -15},
	{"window wrap", "631805400c00", "Z_OK", -8},
	{"fast length extra bits", "e5e081ad6dcbb22cc9011e5963ae7deefb4dfdb5354168ff7f0f000000", "Z_DATA_ERROR", -8},
	{"fast distance extra bits", "25fd81b56d59b66a49eaaf350634eb8cb9f6b91eef674950feffff3f0000", "Z_DATA_ERROR", -8},
	{"fast invalid distance code", "037e0000000000", "Z_DATA_ERROR", -8},
	{"fast invalid literal/length code", "1b070000000000", "Z_DATA_ERROR", -8},
	{"fast 2nd level codes and too far back", "0dc701aeeb380c0441a08772dedffb1fb836b1385dffff00", "Z_DATA_ERROR", -8},
	{"very common case", "6318058c100800000000", "Z_OK", -8},
	{"contiguous and wrap around window", "63606018c9000818181826c0280029000000", "Z_OK", -8},
	{"copy direct from output", "6300030000000000", "Z_STREAM_END", -8},
	{"fast long codes", "edefd19224499224cb7e2b5e16358fecffff002a8079d987f309f7221d96551b8fce5bfe7fbbf7fdfefefdefbfffdffffd7fffcffff7ffe1fff97ffc7ffc1ffeffffbfffffffc0fffcffe0bfff8000", "Z_STREAM_END", -15},
	{"fast end of block", "4a4c4a062c25352d3d23332b3b27372fbfa0b0a8b8a4b4acbca2b22a31293925352d3d23332b3b27372fbf0000", "Z_STREAM_END", -15},
	{"long codes in small pieces", "edefd19224499224cb7e2b5e16358fecffff002a8079d987f309f7221d96551b8fce5bfe7fbbf7fdfefefdefbfffdffffd7fffcffff7ffe1fff97ffc7ffc1ffeffffbfffffffc0fffcffe0bfff8000", "Z_OK", -15},
	{"long codes", "edefd19224499224cb7e2b5e16358fecffff002a8079d987f309f7221d96551b8fce5bfe7fbbf7fdfefefdefbfffdffffd7fffcffff7ffe1fff97ffc7ffc1ffeffffbfffffffc0fffcffe0bfff8000", "try0", -15},
	{"fast window copies", "4b4c4a4e494d4bcfc8cccacec9cdcb2f282c2a2e292d2bafa8ac1a95190d9bd1b01a0dabd1b01a0dabd1b01a75c368588d86d568cc8f86d568588d86d568588d86d568588d86db68588dc6d568588d96d3a361351a56a3adaed1b01af5e968588d86ee68588d86d568df7d34ac46d3e168588dba6d34ac46c36a34458c86d5686b6634ac465be6a361351a56a3e1391a56a371381a56a3f13b1a56a361355a5a8f86d568088c86556a5e0a00", "Z_OK", -12},
	{"fast window write index zero", "4b4c4a4e494d4bcfc8cccacec9cdcb2f282c2a2e292d2bafa8ac1a951905a361351ae7a3768ca2d1f81f0d8351381a1fa38a466370941e0dccd4bc1400", "Z_OK", -9},
	{"fast too far back", "4b4c4a4e494d4bcfc8cccacec9cdcb2f40d89198949c929a969e9199959d939b975f5058545c525a565e51599598949c929a0600", "Z_DATA_ERROR", -15},
	{"fast invalid literal/length code", "4b4c4a4e494d4bcfc8cccacec9cdcb2f184b4c4a4e494d4bcfc8cccacec9cdcb2f282c2a2e292d2bafa8ac4a4c4a4e494d0300", "Z_DATA_ERROR", -15},
	{"fast invalid distance code", "4b4c4a4e494d4bcfc8cccacec9cdcb2f00bec4a4e494d4b4f48cccacec9cdcbcfc82c2a2e292d2b2f28acaaac4a4e494d43400", "Z_DATA_ERROR", -15},
}

// fullWindow is the window size this package decodes with, the largest
// DEFLATE allows. zlib verdicts for smaller windows do not apply to it,
// because a distance that is too far back for zlib can be valid here.
const fullWindow = 15

// TestInfcoverVectors decodes zlib's inflate coverage streams. Each one must
// decode as compress/flate or compress/zlib does: the same output and bytes
// consumed, or an error from both. Where zlib decoded with the full window,
// its verdict is checked as well.
func TestInfcoverVectors(t *testing.T) {
	t.Parallel()

	for _, vector := range infcoverVectors {
		t.Run(vector.desc, func(t *testing.T) {
			t.Parallel()

			src, err := hex.DecodeString(vector.stream)
			if err != nil {
				t.Fatal(err)
			}

			zlib := vector.window >= 0
			decode, reference := inflate.Decompress, func(r io.Reader) (io.Reader, error) {
				return stdflate.NewReader(r), nil
			}

			if zlib {
				decode = inflate.DecompressZlib
				reference = func(r io.Reader) (io.Reader, error) {
					return stdzlib.NewReader(r)
				}
			}

			dst := make([]byte, 1<<16)
			written, consumed, err := decode(dst, src)

			checkReference(t, src, reference, dst[:written], consumed, err)
			checkZlibVerdict(t, vector.result, vector.window, err)
		})
	}
}

func checkReference(
	t *testing.T, src []byte, reference func(io.Reader) (io.Reader, error), got []byte, consumed int, err error,
) {
	t.Helper()

	input := bytes.NewReader(src)

	var want []byte

	zr, wantErr := reference(input)
	if wantErr == nil {
		want, wantErr = io.ReadAll(zr)
	}

	if (err == nil) != (wantErr == nil) {
		t.Fatalf("err = %v, reference err = %v", err, wantErr)
	}

	if err == nil && (!bytes.Equal(got, want) || consumed != len(src)-input.Len()) {
		t.Fatalf("decoded %d bytes and consumed %d, reference %d and %d",
			len(got), consumed, len(want), len(src)-input.Len())
	}
}

// verdict is what zlib's result for a stream requires of this package.
type verdict int

const (
	// anyResult applies to results that depend on zlib's window or output
	// buffer, which the comparison with Go's decoders covers instead.
	anyResult verdict = iota
	decoded
	noDataError
	dataError
	needsDictionary
)

// zlibAutoWindow is the windowBits that makes zlib detect the header, with
// the full window.
const zlibAutoWindow = 47

func verdictFor(result string, window int) verdict {
	fullWindowed := window == -fullWindow || window == fullWindow || window == zlibAutoWindow

	switch result {
	case "Z_STREAM_END":
		return decoded
	case "try0":
		return noDataError
	case "try1":
		return dataError
	case "Z_NEED_DICT":
		return needsDictionary
	case "Z_DATA_ERROR":
		if fullWindowed {
			return dataError
		}
	}

	return anyResult
}

func checkZlibVerdict(t *testing.T, result string, window int, err error) {
	t.Helper()

	incomplete := errors.Is(err, io.ErrUnexpectedEOF)
	matches, want := true, ""

	switch verdictFor(result, window) {
	case decoded:
		matches, want = err == nil, "the whole stream decoded"
	case noDataError:
		matches, want = err == nil || incomplete, "no data error"
	case dataError:
		matches, want = err != nil && !incomplete, "a data error"
	case needsDictionary:
		matches, want = errors.Is(err, inflate.ErrDictionary), "a preset dictionary"
	case anyResult:
	}

	if !matches {
		t.Fatalf("zlib reports %s, got %v", want, err)
	}
}
