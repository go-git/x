//go:build !purego && simd_asmtest

//nolint:testpackage // tests call the unexported NEON kernel directly.
package adler32

import "testing"

// callSumsNEONDirtyRegs calls sumsNEON with every general-purpose and
// vector register the caller does not own set to all ones.
//
//go:noescape
func callSumsNEONDirtyRegs(buf []byte, cols *[blockSize]uint16) (sum, prefix uint32)

// TestSumsNEONIgnoresRegisterState checks that sumsNEON does not read any
// register before writing it, by entering it with all of them dirty.
func TestSumsNEONIgnoresRegisterState(t *testing.T) {
	t.Parallel()

	for name, buf := range kernelInputs() {
		checkKernel(t, name, callSumsNEONDirtyRegs, buf)
	}
}
