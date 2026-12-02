//nolint:testpackage // tests compare the SIMD path against the unexported generic implementation.
package adler32

import (
	"bytes"
	"encoding"
	"encoding/binary"
	"errors"
	"hash"
	stdadler32 "hash/adler32"
	"math/rand/v2"
	"strings"
	"testing"
)

func testLengths() []int {
	return []int{
		0, 1, 2, 3, 31, 32, 33, 63, 64, 65, 127, 128, 129, 1000, 4095, 4096,
		chunkSize - 1, chunkSize, chunkSize + 1,
		nmax - 1, nmax, nmax + 1,
		2*chunkSize + 63, 3*nmax + 17, 1 << 16, 1<<20 + 5,
	}
}

func randomBytes(size int, seed uint64) []byte {
	var key [32]byte
	binary.LittleEndian.PutUint64(key[:], seed)

	buf := make([]byte, size)
	_, _ = rand.NewChaCha8(key).Read(buf)

	return buf
}

func TestChecksumMatchesStdlib(t *testing.T) {
	t.Parallel()

	inputs := map[string]func(size int) []byte{
		"zeros": func(size int) []byte { return make([]byte, size) },
		"ones":  func(size int) []byte { return bytes.Repeat([]byte{0xff}, size) },
		"random": func(size int) []byte {
			return randomBytes(size, 0xc0ffee+uint64(size)) //nolint:gosec // size is a small non-negative test length.
		},
	}

	for name, gen := range inputs {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			for _, size := range testLengths() {
				buf := gen(size)

				want := stdadler32.Checksum(buf)
				if got := Checksum(buf); got != want {
					t.Errorf("Checksum(len=%d) = %#08x, want %#08x", size, got, want)
				}

				if got := updateGeneric(1, buf); got != want {
					t.Errorf("updateGeneric(len=%d) = %#08x, want %#08x", size, got, want)
				}
			}
		})
	}
}

func TestChecksumUnaligned(t *testing.T) {
	t.Parallel()

	buf := randomBytes(4096+blockSize, 42)
	for off := range blockSize {
		in := buf[off : off+4096]
		if got, want := Checksum(in), stdadler32.Checksum(in); got != want {
			t.Errorf("offset %d: Checksum = %#08x, want %#08x", off, got, want)
		}
	}
}

// Starting from a state with both halves at mod-1 exercises the largest
// intermediate sums the chunked SIMD path can produce.
// TestUpdateEveryLength checks every length up to two chunks and a block,
// at every alignment within a block, so that every tail the SIMD kernels
// hand back to the generic code is covered.
func TestUpdateEveryLength(t *testing.T) {
	t.Parallel()

	buf := randomBytes(2*chunkSize+2*blockSize, 7)

	for offset := range blockSize {
		for length := 0; length <= 2*chunkSize+blockSize; length++ {
			input := buf[offset : offset+length]
			if got, want := Update(1, input), updateGeneric(1, input); got != want {
				t.Fatalf("Update(len=%d, offset=%d) = %#08x, want %#08x", length, offset, got, want)
			}
		}
	}
}

func TestUpdateMaximalState(t *testing.T) {
	t.Parallel()

	const start = (mod-1)<<halfBits | (mod - 1)

	for _, size := range testLengths() {
		buf := bytes.Repeat([]byte{0xff}, size)

		want := updateGeneric(start, buf)
		if got := Update(start, buf); got != want {
			t.Errorf("Update(max state, len=%d) = %#08x, want %#08x", size, got, want)
		}
	}
}

func TestDigestIncrementalWrites(t *testing.T) {
	t.Parallel()

	buf := randomBytes(3*nmax+123, 7)
	want := stdadler32.Checksum(buf)

	for _, step := range []int{1, 7, 63, 64, 65, 1000, chunkSize + 3} {
		digest := New()

		for rest := buf; len(rest) > 0; {
			size := min(step, len(rest))

			_, err := digest.Write(rest[:size])
			if err != nil {
				t.Fatal(err)
			}

			rest = rest[size:]
		}

		if got := digest.Sum32(); got != want {
			t.Errorf("step %d: Sum32 = %#08x, want %#08x", step, got, want)
		}
	}
}

func TestDigestHashInterface(t *testing.T) {
	t.Parallel()

	digest := New()
	if digest.Size() != Size || digest.BlockSize() != Size {
		t.Fatalf("Size/BlockSize = %d/%d", digest.Size(), digest.BlockSize())
	}

	_, _ = digest.Write([]byte("Wikipedia"))
	if got := digest.Sum32(); got != 0x11e60398 {
		t.Fatalf("Sum32 = %#08x, want 0x11e60398", got)
	}

	if got := digest.Sum([]byte{0xaa}); !bytes.Equal(got, []byte{0xaa, 0x11, 0xe6, 0x03, 0x98}) {
		t.Fatalf("Sum = %x", got)
	}

	digest.Reset()

	if got := digest.Sum32(); got != 1 {
		t.Fatalf("Sum32 after Reset = %#08x, want 1", got)
	}
}

type stateHash interface {
	hash.Hash32
	encoding.BinaryAppender
	encoding.BinaryMarshaler
	encoding.BinaryUnmarshaler
	hash.Cloner
}

//nolint:ireturn // the tests need every interface of the digest.
func asStateHash(t *testing.T, digest hash.Hash32) stateHash {
	t.Helper()

	state, ok := digest.(stateHash)
	if !ok {
		t.Fatalf("%T does not implement the hash/adler32 state interfaces", digest)
	}

	return state
}

func TestDigestStateInteropWithStdlib(t *testing.T) {
	t.Parallel()

	first, second := randomBytes(9000, 7)[:4321], randomBytes(9000, 8)
	want := stdadler32.Checksum(append(bytes.Clone(first), second...))

	pairs := []struct {
		from, to hash.Hash32
		name     string
	}{
		{New(), stdadler32.New(), "simd to stdlib"},
		{stdadler32.New(), New(), "stdlib to simd"},
	}

	for _, pair := range pairs {
		t.Run(pair.name, func(t *testing.T) {
			t.Parallel()

			_, _ = pair.from.Write(first)

			state, err := asStateHash(t, pair.from).MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}

			restored := asStateHash(t, pair.to)

			err = restored.UnmarshalBinary(state)
			if err != nil {
				t.Fatal(err)
			}

			_, _ = restored.Write(second)
			if got := restored.Sum32(); got != want {
				t.Fatalf("Sum32 = %#08x, want %#08x", got, want)
			}
		})
	}
}

func TestDigestAppendBinary(t *testing.T) {
	t.Parallel()

	digest := asStateHash(t, New())
	_, _ = digest.Write([]byte("Wikipedia"))

	got, err := digest.AppendBinary([]byte{0xaa})
	if err != nil {
		t.Fatal(err)
	}

	want := []byte{0xaa, 'a', 'd', 'l', 0x01, 0x11, 0xe6, 0x03, 0x98}
	if !bytes.Equal(got, want) {
		t.Fatalf("AppendBinary = %x, want %x", got, want)
	}
}

func TestDigestUnmarshalBinaryErrors(t *testing.T) {
	t.Parallel()

	inputs := []struct {
		want  error
		name  string
		state []byte
	}{
		{errStateIdentifier, "empty", nil},
		{errStateIdentifier, "wrong magic", []byte("adl\x02\x00\x00\x00\x01")},
		{errStateSize, "short", []byte("adl\x01\x00\x01")},
		{errStateSize, "long", []byte("adl\x01\x00\x00\x00\x01\x00")},
	}

	for _, input := range inputs {
		t.Run(input.name, func(t *testing.T) {
			t.Parallel()

			digest := asStateHash(t, New())
			_, _ = digest.Write([]byte("abc"))

			err := digest.UnmarshalBinary(input.state)
			if !errors.Is(err, input.want) {
				t.Fatalf("UnmarshalBinary error = %v, want %v", err, input.want)
			}

			if got := digest.Sum32(); got != 0x024d0127 {
				t.Fatalf("Sum32 after failed UnmarshalBinary = %#08x, want 0x024d0127", got)
			}
		})
	}
}

func TestDigestClone(t *testing.T) {
	t.Parallel()

	digest := asStateHash(t, New())
	_, _ = digest.Write([]byte("Wiki"))

	cloned, err := digest.Clone()
	if err != nil {
		t.Fatal(err)
	}

	clone := asStateHash(t, cloned.(hash.Hash32)) //nolint:forcetypeassert // Clone returns the digest type.

	_, _ = clone.Write([]byte("pedia"))
	_, _ = digest.Write([]byte("x"))

	if got := clone.Sum32(); got != 0x11e60398 {
		t.Fatalf("clone Sum32 = %#08x, want 0x11e60398", got)
	}

	if got, want := digest.Sum32(), stdadler32.Checksum([]byte("Wikix")); got != want {
		t.Fatalf("original Sum32 = %#08x, want %#08x", got, want)
	}
}

// RFC 1950 publishes no test vectors. These are the values commonly used by
// Adler-32 implementations, cross-checked against hash/adler32.
func TestGoldenVectors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		in   string
		want uint32
	}{
		{"", 0x00000001},
		{"a", 0x00620062},
		{"abc", 0x024d0127},
		{"message digest", 0x29750586},
		{"abcdefghijklmnopqrstuvwxyz", 0x90860b20},
		{"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", 0x8adb150c},
		{strings.Repeat("1234567890", 8), 0x97b61069},
		{"Wikipedia", 0x11e60398},
	}

	for _, test := range tests {
		if got := Checksum([]byte(test.in)); got != test.want {
			t.Errorf("Checksum(%q) = %#08x, want %#08x", test.in, got, test.want)
		}

		if got := stdadler32.Checksum([]byte(test.in)); got != test.want {
			t.Errorf("hash/adler32 Checksum(%q) = %#08x, want %#08x", test.in, got, test.want)
		}
	}
}

// FuzzChecksum uses hash/adler32 as an independent oracle. The input is
// also written in two parts at split, so state carried between writes is
// checked too.
func FuzzChecksum(f *testing.F) {
	f.Add([]byte("Wikipedia"), uint16(4))
	f.Add(bytes.Repeat([]byte{0xff}, 2*chunkSize+65), uint16(chunkSize+1))
	f.Add(randomBytes(nmax+100, 3), uint16(63))

	f.Fuzz(func(t *testing.T, input []byte, split uint16) {
		want := stdadler32.Checksum(input)
		if got := Checksum(input); got != want {
			t.Fatalf("Checksum(len=%d) = %#08x, want %#08x", len(input), got, want)
		}

		cut := min(int(split), len(input))
		digest := New()
		_, _ = digest.Write(input[:cut])
		_, _ = digest.Write(input[cut:])

		if got := digest.Sum32(); got != want {
			t.Fatalf("split write at %d of %d = %#08x, want %#08x", cut, len(input), got, want)
		}
	})
}

// FuzzUpdate checks arbitrary starting states, which hash/adler32 cannot
// be seeded with directly. They include halves that are not reduced modulo
// 65521, which UnmarshalBinary accepts as hash/adler32 does. The generic
// implementation is the oracle.
func FuzzUpdate(f *testing.F) {
	f.Add(uint32(1), []byte("hello"))
	f.Add(uint32((mod-1)<<halfBits|(mod-1)), bytes.Repeat([]byte{0xff}, 300))
	f.Add(uint32(0xffffffff), bytes.Repeat([]byte{0xff}, nmax+1))

	f.Fuzz(func(t *testing.T, adler uint32, input []byte) {
		if got, want := Update(adler, input), updateGeneric(adler, input); got != want {
			t.Fatalf("Update(%#08x, len=%d) = %#08x, want %#08x", adler, len(input), got, want)
		}
	})
}

// FuzzUnmarshalBinary restores the same state into this package and into
// hash/adler32, which accepts any 32-bit state, including halves that are
// not reduced modulo 65521. Both must agree on whether the state is valid,
// on every checksum after it and on what they marshal.
func FuzzUnmarshalBinary(f *testing.F) {
	f.Add([]byte(magic+"\x00\x00\x00\x01"), []byte("Wikipedia"), uint16(4))
	f.Add([]byte(magic+"\xff\xf0\xff\xf0"), bytes.Repeat([]byte{0xff}, 2*chunkSize+65), uint16(chunkSize+1))
	f.Add([]byte(magic+"\xff\xff\xff\xff"), bytes.Repeat([]byte{0xff}, nmax+1), uint16(blockSize))
	f.Add([]byte(magic+"\x00\x00"), []byte{}, uint16(0))

	f.Fuzz(func(t *testing.T, state, input []byte, split uint16) {
		want := asStateHash(t, stdadler32.New())
		got := asStateHash(t, New())

		wantErr := want.UnmarshalBinary(state)
		gotErr := got.UnmarshalBinary(state)

		if (gotErr == nil) != (wantErr == nil) {
			t.Fatalf("UnmarshalBinary(%x) error = %v, hash/adler32 error = %v", state, gotErr, wantErr)
		}

		if gotErr != nil {
			return
		}

		cloned, err := got.Clone()
		if err != nil {
			t.Fatalf("Clone: %v", err)
		}

		clone, ok := cloned.(hash.Hash32)
		if !ok {
			t.Fatalf("Clone returned %T, not a hash.Hash32", cloned)
		}

		cut := min(int(split), len(input))
		_, _ = want.Write(input)
		_, _ = got.Write(input[:cut])
		_, _ = got.Write(input[cut:])
		_, _ = clone.Write(input)

		if got.Sum32() != want.Sum32() || clone.Sum32() != want.Sum32() {
			t.Fatalf("from state %x over %d bytes: Sum32 = %#08x, clone %#08x, hash/adler32 %#08x",
				state, len(input), got.Sum32(), clone.Sum32(), want.Sum32())
		}

		gotState, err := got.MarshalBinary()
		if err != nil {
			t.Fatalf("MarshalBinary: %v", err)
		}

		wantState, err := want.MarshalBinary()
		if err != nil {
			t.Fatalf("hash/adler32 MarshalBinary: %v", err)
		}

		if !bytes.Equal(gotState, wantState) {
			t.Fatalf("MarshalBinary = %x, hash/adler32 %x", gotState, wantState)
		}
	})
}
