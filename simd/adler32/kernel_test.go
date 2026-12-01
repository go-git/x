//go:build (amd64 || arm64) && !purego

//nolint:testpackage // tests call the unexported SIMD kernels directly.
package adler32

import (
	"bytes"
	"testing"
)

// sumsReference computes in Go what the SIMD kernels return.
func sumsReference(buf []byte) (uint32, uint32, uint32) {
	var sum, weighted, prefix uint32

	for off := 0; off < len(buf); off += blockSize {
		prefix += sum

		weight := uint32(blockSize)
		for _, x := range buf[off : off+blockSize] {
			sum += uint32(x)
			weighted += weight * uint32(x)
			weight--
		}
	}

	return sum, weighted, prefix
}

func kernelInputs() map[string][]byte {
	return map[string][]byte{
		"one block":       randomBytes(blockSize, 11),
		"two blocks":      randomBytes(2*blockSize, 12),
		"full chunk":      randomBytes(chunkSize, 13),
		"full chunk 0xff": bytes.Repeat([]byte{0xff}, chunkSize),
		"ascending":       ascending(chunkSize),
	}
}

func ascending(size int) []byte {
	buf := make([]byte, size)
	for i := range buf {
		buf[i] = byte(i)
	}

	return buf
}

func checkKernel(t *testing.T, name string, kernel func([]byte) (uint32, uint32, uint32), buf []byte) {
	t.Helper()

	wantSum, wantWeighted, wantPrefix := sumsReference(buf)

	sum, weighted, prefix := kernel(buf)
	if sum != wantSum || weighted != wantWeighted || prefix != wantPrefix {
		t.Errorf("%s: sum, weighted, prefix = %d, %d, %d, want %d, %d, %d",
			name, sum, weighted, prefix, wantSum, wantWeighted, wantPrefix)
	}
}

func TestSums(t *testing.T) {
	t.Parallel()

	if !hasSIMD() {
		t.Skip("CPU lacks the SIMD extension the kernel needs")
	}

	for name, buf := range kernelInputs() {
		checkKernel(t, name, sums, buf)
	}
}

func FuzzSums(f *testing.F) {
	f.Add(randomBytes(blockSize, 1))
	f.Add(bytes.Repeat([]byte{0xff}, chunkSize))

	f.Fuzz(func(t *testing.T, input []byte) {
		if !hasSIMD() {
			t.Skip("CPU lacks the SIMD extension the kernel needs")
		}

		size := min(len(input), chunkSize) &^ (blockSize - 1)
		if size == 0 {
			return
		}

		checkKernel(t, "fuzz", sums, input[:size])
	})
}
