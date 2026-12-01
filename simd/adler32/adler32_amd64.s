//go:build !purego

#include "textflag.h"

// The block structure, a byte sum, a weighted sum and a running prefix of
// the byte sums, follows the SSSE3 kernel in Chromium's zlib[1]. No code
// was copied from it.
//
// [1]: https://chromium.googlesource.com/chromium/src/+/main/third_party/zlib/adler32_simd.c

// weights holds the per-byte multipliers for one 64-byte block: 64 down to 1.
// VPMADDUBSW treats them as signed bytes, so they must stay below 128.
DATA weights<>+0(SB)/8, $0x393a3b3c3d3e3f40
DATA weights<>+8(SB)/8, $0x3132333435363738
DATA weights<>+16(SB)/8, $0x292a2b2c2d2e2f30
DATA weights<>+24(SB)/8, $0x2122232425262728
DATA weights<>+32(SB)/8, $0x191a1b1c1d1e1f20
DATA weights<>+40(SB)/8, $0x1112131415161718
DATA weights<>+48(SB)/8, $0x090a0b0c0d0e0f10
DATA weights<>+56(SB)/8, $0x0102030405060708
GLOBL weights<>(SB), RODATA|NOPTR, $64

// HSUM adds the eight 32-bit lanes of Y register y into the low lane of its
// X alias x, using t as scratch, and stores the result in the 32-bit
// register r.
#define HSUM(y, x, t, r) \
	VEXTRACTI128 $1, y, t  \
	VPADDD       t, x, x   \
	VPSHUFD      $0x4e, x, t \
	VPADDD       t, x, x   \
	VPSHUFD      $0xb1, x, t \
	VPADDD       t, x, x   \
	VMOVD        x, r

// func sumsAVX2(buf []byte) (sum, weighted, prefix uint32)
//
// Register use:
//   Y0  per-lane sum of bytes (sum). VPSADBW yields 64-bit lanes whose
//       upper halves stay zero, so 32-bit adds are safe.
//   Y1  per-lane weighted sums (weighted).
//   Y2  per-lane sum of Y0 taken before each block (prefix).
//   Y3  weights 64..33 for the first 32 bytes of a block.
//   Y4  weights 32..1 for the second 32 bytes of a block.
//   Y5  sixteen 16-bit ones, used by VPMADDWD to widen pairs to 32 bits.
//   Y6  zero, the VPSADBW reference.
TEXT ·sumsAVX2(SB), NOSPLIT, $0-36
	MOVQ buf_base+0(FP), SI
	MOVQ buf_len+8(FP), CX
	SHRQ $6, CX

	VPXOR   Y0, Y0, Y0
	VPXOR   Y1, Y1, Y1
	VPXOR   Y2, Y2, Y2
	VMOVDQU weights<>+0(SB), Y3
	VMOVDQU weights<>+32(SB), Y4
	MOVL    $0x00010001, AX
	VMOVD   AX, X5
	VPBROADCASTD X5, Y5
	VPXOR   Y6, Y6, Y6

loop:
	VMOVDQU (SI), Y7
	VMOVDQU 32(SI), Y8

	VPADDD Y0, Y2, Y2

	VPSADBW Y6, Y7, Y9
	VPSADBW Y6, Y8, Y10
	VPADDD  Y9, Y0, Y0
	VPADDD  Y10, Y0, Y0

	VPMADDUBSW Y3, Y7, Y9
	VPMADDUBSW Y4, Y8, Y10
	VPMADDWD   Y5, Y9, Y9
	VPMADDWD   Y5, Y10, Y10
	VPADDD     Y9, Y1, Y1
	VPADDD     Y10, Y1, Y1

	ADDQ $64, SI
	DECQ CX
	JNZ  loop

	HSUM(Y0, X0, X9, AX)
	HSUM(Y1, X1, X9, BX)
	HSUM(Y2, X2, X9, DX)
	VZEROUPPER

	MOVL AX, sum+24(FP)
	MOVL BX, weighted+28(FP)
	MOVL DX, prefix+32(FP)
	RET
