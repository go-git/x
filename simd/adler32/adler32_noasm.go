//go:build (!amd64 && !arm64) || purego

package adler32

func update(adler uint32, buf []byte) uint32 {
	return updateGeneric(adler, buf)
}
