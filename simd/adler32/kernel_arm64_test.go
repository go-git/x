//go:build !purego

//nolint:testpackage // tests call the unexported NEON kernel directly.
package adler32

import (
	"bytes"
	"testing"
)

// sumsReference computes in Go what sumsNEON returns.
func sumsReference(buf []byte) (uint32, uint32, [blockSize]uint16) {
	var (
		sum, prefix uint32
		cols        [blockSize]uint16
	)

	for off := 0; off < len(buf); off += blockSize {
		prefix += sum

		for col, x := range buf[off : off+blockSize] {
			sum += uint32(x)
			cols[col] += uint16(x)
		}
	}

	return sum, prefix, cols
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

func checkKernel(t *testing.T, name string, kernel func([]byte, *[blockSize]uint16) (uint32, uint32), buf []byte) {
	t.Helper()

	wantSum, wantPrefix, wantCols := sumsReference(buf)

	var cols [blockSize]uint16

	sum, prefix := kernel(buf, &cols)
	if sum != wantSum || prefix != wantPrefix {
		t.Errorf("%s: sum, prefix = %d, %d, want %d, %d", name, sum, prefix, wantSum, wantPrefix)
	}

	if cols != wantCols {
		t.Errorf("%s: columns = %v, want %v", name, cols, wantCols)
	}
}

func TestSumsNEON(t *testing.T) {
	t.Parallel()

	for name, buf := range kernelInputs() {
		checkKernel(t, name, sumsNEON, buf)
	}
}

func FuzzSumsNEON(f *testing.F) {
	f.Add(randomBytes(blockSize, 1))
	f.Add(bytes.Repeat([]byte{0xff}, chunkSize))

	f.Fuzz(func(t *testing.T, input []byte) {
		size := min(len(input), chunkSize) &^ (blockSize - 1)
		if size == 0 {
			return
		}

		checkKernel(t, "fuzz", sumsNEON, input[:size])
	})
}
