//go:build !purego && simd_asmtest

//nolint:testpackage // tests call the unexported AVX2 kernel directly.
package adler32

import "testing"

// callSumsAVX2DirtyRegs calls sumsAVX2 with every general-purpose and
// vector register the caller does not own set to all ones.
//
//go:noescape
func callSumsAVX2DirtyRegs(buf []byte) (sum, weighted, prefix uint32)

// TestSumsAVX2IgnoresRegisterState checks that sumsAVX2 does not read any
// register before writing it, by entering it with all of them dirty.
func TestSumsAVX2IgnoresRegisterState(t *testing.T) {
	t.Parallel()

	if !hasSIMD() {
		t.Skip("CPU lacks AVX2")
	}

	for name, buf := range kernelInputs() {
		checkKernel(t, name, callSumsAVX2DirtyRegs, buf)
	}
}
