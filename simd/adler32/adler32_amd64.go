//go:build !purego

package adler32

import "golang.org/x/sys/cpu"

// sumsAVX2 consumes buf in 64-byte blocks. len(buf) must be a non-zero
// multiple of blockSize and at most chunkSize. Starting from a zero state,
// it returns:
//
//	sum: the sum of all bytes.
//	weighted: the sum over blocks of each byte weighted by (64 - its index
//	    in the block).
//	prefix: the sum over blocks of the running sum before that block.
//
//go:noescape
func sumsAVX2(buf []byte) (sum, weighted, prefix uint32)

func update(adler uint32, buf []byte) uint32 {
	if !cpu.X86.HasAVX2 || len(buf) < blockSize {
		return updateGeneric(adler, buf)
	}

	sum1, sum2 := adler&halfMask, adler>>halfBits

	for len(buf) >= blockSize {
		size := min(len(buf), chunkSize) &^ (blockSize - 1)
		sum, weighted, prefix := sumsAVX2(buf[:size])

		// For k blocks of 64 bytes, starting from (sum1, sum2):
		//   sum1' = sum1 + sum
		//   sum2' = sum2 + 64*k*sum1 + 64*prefix + weighted
		// Every term is non-negative and size <= nmax, so sum2' fits in 32
		// bits. The size conversion cannot overflow as size <= chunkSize.
		sum2 += uint32(size)*sum1 + blockSize*prefix + weighted //nolint:gosec // see above.
		sum1 += sum
		sum1 %= mod
		sum2 %= mod
		buf = buf[size:]
	}

	return updateGeneric(sum2<<halfBits|sum1, buf)
}
