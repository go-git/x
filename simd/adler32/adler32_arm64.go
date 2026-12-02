//go:build !purego

package adler32

// sumsNEON has the same contract as sumsAVX2.
//
//go:noescape
func sumsNEON(buf []byte) (sum, weighted, prefix uint32)

// AdvSIMD is mandatory on arm64, so no CPU feature check is needed.
func hasSIMD() bool { return true }

func sums(buf []byte) (uint32, uint32, uint32) { return sumsNEON(buf) }
