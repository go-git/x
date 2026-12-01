//nolint:testpackage // benchmarks compare against the unexported generic implementation.
package adler32

import (
	stdadler32 "hash/adler32"
	"strconv"
	"testing"
)

func BenchmarkChecksum(b *testing.B) {
	impls := []struct {
		fn   func([]byte) uint32
		name string
	}{
		{Checksum, "simd"},
		{func(buf []byte) uint32 { return updateGeneric(1, buf) }, "generic"},
		{stdadler32.Checksum, "stdlib"},
	}

	for _, size := range []int{64, 512, 4 << 10, 64 << 10, 1 << 20} {
		buf := randomBytes(size, 1)

		for _, impl := range impls {
			b.Run(impl.name+"/"+strconv.Itoa(size), func(b *testing.B) {
				b.SetBytes(int64(size))

				for b.Loop() {
					impl.fn(buf)
				}
			})
		}
	}
}
