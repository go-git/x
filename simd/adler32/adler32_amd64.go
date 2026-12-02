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

func hasSIMD() bool { return cpu.X86.HasAVX2 }

func sums(buf []byte) (uint32, uint32, uint32) { return sumsAVX2(buf) }
