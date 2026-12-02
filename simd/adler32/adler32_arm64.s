//go:build !purego

#include "textflag.h"

// The block structure, pairwise byte sums, per-column sums weighted once
// after the loop and a running prefix of the byte sums, follows the NEON
// kernel in Chromium's zlib[1]. No code was copied from it.
//
// [1]: https://chromium.googlesource.com/chromium/src/+/main/third_party/zlib/adler32_simd.c

// The Go assembler supports neither the pairwise widening adds nor the
// widening multiplies, so they are encoded by hand. The Go disassembler
// decodes them, which is how to check them after a change:
//
//   GOARCH=arm64 go test -c -o adler32.test . &&
//     go tool objdump -s 'sumsNEON.abi0$' adler32.test
//
// UADDLP Vd.8H, Vn.16B        is 0x6e202800 | Rn<<5 | Rd
// UADALP Vd.8H, Vn.16B        is 0x6e206800 | Rn<<5 | Rd
// UADALP Vd.4S, Vn.8H         is 0x6e606800 | Rn<<5 | Rd
// UMULL  Vd.4S, Vn.4H, Vm.4H  is 0x2e60c000 | Rm<<16 | Rn<<5 | Rd
// UMULL2 Vd.4S, Vn.8H, Vm.8H  is 0x6e60c000 | Rm<<16 | Rn<<5 | Rd
// UMLAL  Vd.4S, Vn.4H, Vm.4H  is 0x2e608000 | Rm<<16 | Rn<<5 | Rd
// UMLAL2 Vd.4S, Vn.8H, Vm.8H  is 0x6e608000 | Rm<<16 | Rn<<5 | Rd

// weights holds the per-column multipliers for one 64-byte block as 16-bit
// lanes: 64 down to 1.
DATA weights<>+0(SB)/8, $0x003d003e003f0040
DATA weights<>+8(SB)/8, $0x0039003a003b003c
DATA weights<>+16(SB)/8, $0x0035003600370038
DATA weights<>+24(SB)/8, $0x0031003200330034
DATA weights<>+32(SB)/8, $0x002d002e002f0030
DATA weights<>+40(SB)/8, $0x0029002a002b002c
DATA weights<>+48(SB)/8, $0x0025002600270028
DATA weights<>+56(SB)/8, $0x0021002200230024
DATA weights<>+64(SB)/8, $0x001d001e001f0020
DATA weights<>+72(SB)/8, $0x0019001a001b001c
DATA weights<>+80(SB)/8, $0x0015001600170018
DATA weights<>+88(SB)/8, $0x0011001200130014
DATA weights<>+96(SB)/8, $0x000d000e000f0010
DATA weights<>+104(SB)/8, $0x0009000a000b000c
DATA weights<>+112(SB)/8, $0x0005000600070008
DATA weights<>+120(SB)/8, $0x0001000200030004
GLOBL weights<>(SB), RODATA|NOPTR, $128

// func sumsNEON(buf []byte) (sum, weighted, prefix uint32)
//
// The weighted sum is taken from per-column byte sums once all blocks are
// consumed, rather than per block. Each column holds at most 86 bytes of 255,
// so 16 bits are enough, and each weighted column fits in 32 bits.
//
// Register use:
//   R0       input pointer.
//   R1       remaining 64-byte blocks.
//   R2       weights pointer.
//   V0-V3    the 64 bytes of the current block, then the weights.
//   V4       the block's bytes summed pairwise into eight 16-bit lanes.
//   V4-V7    the rest of the weights, once the loop is done.
//   V16      running sum of bytes (sum) in four 32-bit lanes.
//   V17      running sum of V16 taken before each block (prefix).
//   V20-V27  per-column byte sums in 16-bit lanes, eight columns each.
//   V28-V29  weighted column sums (weighted) in 32-bit lanes.
TEXT ·sumsNEON(SB), NOSPLIT, $0-36
	MOVD buf_base+0(FP), R0
	MOVD buf_len+8(FP), R1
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

	MOVD   $weights<>(SB), R2
	VLD1.P 64(R2), [V0.H8, V1.H8, V2.H8, V3.H8]
	VLD1   (R2), [V4.H8, V5.H8, V6.H8, V7.H8]

	WORD $0x2e60c29c // UMULL  V28.4S, V20.4H, V0.4H
	WORD $0x6e60c29d // UMULL2 V29.4S, V20.8H, V0.8H
	WORD $0x2e6182bc // UMLAL  V28.4S, V21.4H, V1.4H
	WORD $0x6e6182bd // UMLAL2 V29.4S, V21.8H, V1.8H
	WORD $0x2e6282dc // UMLAL  V28.4S, V22.4H, V2.4H
	WORD $0x6e6282dd // UMLAL2 V29.4S, V22.8H, V2.8H
	WORD $0x2e6382fc // UMLAL  V28.4S, V23.4H, V3.4H
	WORD $0x6e6382fd // UMLAL2 V29.4S, V23.8H, V3.8H
	WORD $0x2e64831c // UMLAL  V28.4S, V24.4H, V4.4H
	WORD $0x6e64831d // UMLAL2 V29.4S, V24.8H, V4.8H
	WORD $0x2e65833c // UMLAL  V28.4S, V25.4H, V5.4H
	WORD $0x6e65833d // UMLAL2 V29.4S, V25.8H, V5.8H
	WORD $0x2e66835c // UMLAL  V28.4S, V26.4H, V6.4H
	WORD $0x6e66835d // UMLAL2 V29.4S, V26.8H, V6.8H
	WORD $0x2e67837c // UMLAL  V28.4S, V27.4H, V7.4H
	WORD $0x6e67837d // UMLAL2 V29.4S, V27.8H, V7.8H
	VADD V28.S4, V29.S4, V28.S4

	VADDV V16.S4, V16
	VADDV V28.S4, V28
	VADDV V17.S4, V17
	VMOV  V16.S[0], R3
	VMOV  V28.S[0], R4
	VMOV  V17.S[0], R5
	MOVW  R3, sum+24(FP)
	MOVW  R4, weighted+28(FP)
	MOVW  R5, prefix+32(FP)
	RET
