//go:build !purego

#include "textflag.h"

// The block structure, pairwise byte sums, per-column sums weighted once
// after the loop and a running prefix of the byte sums, follows the NEON
// kernel in Chromium's zlib[1]. No code was copied from it.
//
// [1]: https://chromium.googlesource.com/chromium/src/+/main/third_party/zlib/adler32_simd.c

// The Go assembler does not support the pairwise widening adds, so they are
// encoded by hand. The Go disassembler decodes them, which is how to check
// them after a change:
//
//   GOARCH=arm64 go test -c -o adler32.test . &&
//     go tool objdump -s 'sumsNEON.abi0$' adler32.test
//
// UADDLP Vd.8H, Vn.16B  is 0x6e202800 | Rn<<5 | Rd
// UADALP Vd.8H, Vn.16B  is 0x6e206800 | Rn<<5 | Rd
// UADALP Vd.4S, Vn.8H   is 0x6e606800 | Rn<<5 | Rd

// func sumsNEON(buf []byte, cols *[64]uint16) (sum, prefix uint32)
//
// Register use:
//   R0       input pointer.
//   R1       remaining 64-byte blocks.
//   R2       cols pointer.
//   V0-V3    the 64 bytes of the current block.
//   V4       the block's bytes summed pairwise into eight 16-bit lanes.
//   V16      running sum of bytes (sum) in four 32-bit lanes.
//   V17      running sum of V16 taken before each block (prefix).
//   V20-V27  per-column byte sums in 16-bit lanes, eight columns each.
TEXT ·sumsNEON(SB), NOSPLIT, $0-40
	MOVD buf_base+0(FP), R0
	MOVD buf_len+8(FP), R1
	MOVD cols+24(FP), R2
	LSR  $6, R1, R1

	VEOR V16.B16, V16.B16, V16.B16
	VEOR V17.B16, V17.B16, V17.B16
	VEOR V20.B16, V20.B16, V20.B16
	VEOR V21.B16, V21.B16, V21.B16
	VEOR V22.B16, V22.B16, V22.B16
	VEOR V23.B16, V23.B16, V23.B16
	VEOR V24.B16, V24.B16, V24.B16
	VEOR V25.B16, V25.B16, V25.B16
	VEOR V26.B16, V26.B16, V26.B16
	VEOR V27.B16, V27.B16, V27.B16

loop:
	VLD1.P 64(R0), [V0.B16, V1.B16, V2.B16, V3.B16]

	VADD V16.S4, V17.S4, V17.S4

	WORD $0x6e202804 // UADDLP V4.8H, V0.16B
	WORD $0x6e206824 // UADALP V4.8H, V1.16B
	WORD $0x6e206844 // UADALP V4.8H, V2.16B
	WORD $0x6e206864 // UADALP V4.8H, V3.16B
	WORD $0x6e606890 // UADALP V16.4S, V4.8H

	VUADDW  V0.B8, V20.H8, V20.H8
	VUADDW2 V0.B16, V21.H8, V21.H8
	VUADDW  V1.B8, V22.H8, V22.H8
	VUADDW2 V1.B16, V23.H8, V23.H8
	VUADDW  V2.B8, V24.H8, V24.H8
	VUADDW2 V2.B16, V25.H8, V25.H8
	VUADDW  V3.B8, V26.H8, V26.H8
	VUADDW2 V3.B16, V27.H8, V27.H8

	SUBS $1, R1, R1
	BNE  loop

	VST1.P [V20.H8, V21.H8, V22.H8, V23.H8], 64(R2)
	VST1   [V24.H8, V25.H8, V26.H8, V27.H8], (R2)

	VADDV V16.S4, V16
	VADDV V17.S4, V17
	VMOV  V16.S[0], R3
	VMOV  V17.S[0], R4
	MOVW  R3, sum+32(FP)
	MOVW  R4, prefix+36(FP)
	RET
