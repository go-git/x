//go:build !purego

package adler32

// sumsNEON consumes buf in 64-byte blocks. len(buf) must be a non-zero
// multiple of blockSize and at most chunkSize. Starting from a zero state,
// it returns:
//
//	sum: the sum of all bytes.
//	prefix: the sum over blocks of the running sum before that block.
//
// It also stores in cols the sum of the bytes at each offset within a
// block, across all blocks. Each column holds at most 86 bytes of 255, so
// 16 bits are enough.
//
//go:noescape
func sumsNEON(buf []byte, cols *[blockSize]uint16) (sum, prefix uint32)

// AdvSIMD is mandatory on arm64, so no CPU feature check is needed.
func update(adler uint32, buf []byte) uint32 {
	if len(buf) < blockSize {
		return updateGeneric(adler, buf)
	}

	sum1, sum2 := adler&halfMask, adler>>halfBits

	var cols [blockSize]uint16

	for len(buf) >= blockSize {
		size := min(len(buf), chunkSize) &^ (blockSize - 1)
		sum, prefix := sumsNEON(buf[:size], &cols)

		// NEON has no widening multiply-accumulate in the Go assembler, so
		// the per-column weights are applied here, once per chunk.
		// The first column is weighted by 64 and the last by 1.
		var weighted uint32

		weight := uint32(blockSize)
		for _, colSum := range cols {
			weighted += weight * uint32(colSum)
			weight--
		}

		// See update in adler32_amd64.go for the bounds of this sum.
		// The size conversion cannot overflow as size <= chunkSize.
		sum2 += uint32(size)*sum1 + blockSize*prefix + weighted //nolint:gosec // see above.
		sum1 += sum
		sum1 %= mod
		sum2 %= mod
		buf = buf[size:]
	}

	return updateGeneric(sum2<<halfBits|sum1, buf)
}
