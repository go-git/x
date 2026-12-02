//go:build !purego && simd_asmtest

#include "textflag.h"

// func callSumsAVX2DirtyRegs(buf []byte) (sum, weighted, prefix uint32)
//
// Calls sumsAVX2 with every general-purpose and vector register the caller
// does not own set to all ones. It is only built with the simd_asmtest tag,
// to catch the kernel reading a register before writing it.
TEXT ·callSumsAVX2DirtyRegs(SB), NOSPLIT, $40-36
	MOVQ buf_base+0(FP), AX
	MOVQ AX, 0(SP)
	MOVQ buf_len+8(FP), AX
	MOVQ AX, 8(SP)
	MOVQ buf_cap+16(FP), AX
	MOVQ AX, 16(SP)

	// SP and BP hold the stack and frame pointers, R14 holds g and R15 is
	// reserved for dynamic linking.
	MOVQ $-1, AX
	MOVQ AX, BX
	MOVQ AX, CX
	MOVQ AX, DX
	MOVQ AX, SI
	MOVQ AX, DI
	MOVQ AX, R8
	MOVQ AX, R9
	MOVQ AX, R10
	MOVQ AX, R11
	MOVQ AX, R12
	MOVQ AX, R13

	VPCMPEQB Y0, Y0, Y0
	VPCMPEQB Y1, Y1, Y1
	VPCMPEQB Y2, Y2, Y2
	VPCMPEQB Y3, Y3, Y3
	VPCMPEQB Y4, Y4, Y4
	VPCMPEQB Y5, Y5, Y5
	VPCMPEQB Y6, Y6, Y6
	VPCMPEQB Y7, Y7, Y7
	VPCMPEQB Y8, Y8, Y8
	VPCMPEQB Y9, Y9, Y9
	VPCMPEQB Y10, Y10, Y10
	VPCMPEQB Y11, Y11, Y11
	VPCMPEQB Y12, Y12, Y12
	VPCMPEQB Y13, Y13, Y13
	VPCMPEQB Y14, Y14, Y14
	VPCMPEQB Y15, Y15, Y15

	CALL ·sumsAVX2(SB)

	MOVL 24(SP), AX
	MOVL AX, sum+24(FP)
	MOVL 28(SP), AX
	MOVL AX, weighted+28(FP)
	MOVL 32(SP), AX
	MOVL AX, prefix+32(FP)
	RET
