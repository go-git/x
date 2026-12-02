package gogitbench_test

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"testing"

	fixtures "github.com/go-git/go-git-fixtures/v6"
	kzlib "github.com/klauspost/compress/zlib"

	"github.com/go-git/go-git/v6/plumbing"
	format "github.com/go-git/go-git/v6/plumbing/format/config"
	"github.com/go-git/go-git/v6/plumbing/format/objfile"
	"github.com/go-git/go-git/v6/plumbing/format/packfile"
	"github.com/go-git/go-git/v6/storage/memory"
	"github.com/go-git/go-git/v6/x/plugin"

	"github.com/go-git/x/plugin/zlib"
)

//nolint:gochecknoglobals // test flags must be package level so TestMain can parse them.
var provider = flag.String("zlib", "stdlib", "zlib provider: stdlib, klauspost or simd")

var (
	errUnknownProvider = errors.New("unknown zlib provider")
	errNotZlibReader   = errors.New("klauspost reader does not implement plugin.ZlibReader")
)

// klauspostProvider mirrors how entiredb registers klauspost/compress/zlib.
type klauspostProvider struct{}

//nolint:ireturn // the go-git plugin.ZlibProvider interface requires this signature.
func (klauspostProvider) NewReader(src io.Reader) (plugin.ZlibReader, error) {
	zr, err := kzlib.NewReader(src)
	if err != nil {
		return nil, fmt.Errorf("klauspost zlib: %w", err)
	}

	zlr, ok := zr.(plugin.ZlibReader)
	if !ok {
		return nil, errNotZlibReader
	}

	return zlr, nil
}

//nolint:ireturn // the go-git plugin.ZlibProvider interface requires this signature.
func (klauspostProvider) NewWriter(dst io.Writer) plugin.ZlibWriter {
	return kzlib.NewWriter(dst)
}

func registerProvider(name string) error {
	var factory func() plugin.ZlibProvider

	switch name {
	case "stdlib":
		return nil
	case "klauspost":
		factory = func() plugin.ZlibProvider { return klauspostProvider{} }
	case "simd":
		factory = func() plugin.ZlibProvider { return zlib.NewProvider() }
	default:
		return fmt.Errorf("%w: %q", errUnknownProvider, name)
	}

	err := plugin.Register(plugin.Zlib(), factory)
	if err != nil {
		return fmt.Errorf("register %s zlib provider: %w", name, err)
	}

	return nil
}

func TestMain(m *testing.M) {
	flag.Parse()

	err := registerProvider(*provider)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}

	os.Exit(m.Run())
}

type pack struct {
	name string
	url  string
}

func packs() []pack {
	return []pack{
		{"go-git", "https://github.com/src-d/go-git.git"},
		{"spinnaker", "https://github.com/spinnaker/spinnaker.git"},
	}
}

func packData(b *testing.B, url string) []byte {
	b.Helper()

	file, err := fixtures.ByURL(url).ByTag("packfile").One().Packfile()
	if err != nil {
		b.Fatal(err)
	}

	b.Cleanup(func() { _ = file.Close() })

	data, err := io.ReadAll(file)
	if err != nil {
		b.Fatal(err)
	}

	return data
}

// BenchmarkScanner inflates every object in the pack, as fetch and index
// paths do.
func BenchmarkScanner(b *testing.B) {
	for _, p := range packs() {
		data := packData(b, p.url)

		b.Run(p.name, func(b *testing.B) {
			b.SetBytes(int64(len(data)))
			b.ReportAllocs()

			for b.Loop() {
				scanner := packfile.NewScanner(bytes.NewReader(data))
				for scanner.Scan() {
				}

				err := scanner.Error()
				if err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// BenchmarkParse resolves deltas and hashes every object into memory
// storage, the path taken when cloning into a memory repository.
func BenchmarkParse(b *testing.B) {
	for _, p := range packs() {
		data := packData(b, p.url)

		b.Run(p.name, func(b *testing.B) {
			b.SetBytes(int64(len(data)))
			b.ReportAllocs()

			for b.Loop() {
				parser := packfile.NewParser(bytes.NewReader(data), packfile.WithStorage(memory.NewStorage()))

				_, err := parser.Parse()
				if err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func loadObjects(b *testing.B, data []byte) (*memory.Storage, []plumbing.Hash, int64) {
	b.Helper()

	storage := memory.NewStorage()

	_, err := packfile.NewParser(bytes.NewReader(data), packfile.WithStorage(storage)).Parse()
	if err != nil {
		b.Fatal(err)
	}

	iter, err := storage.IterEncodedObjects(plumbing.AnyObject)
	if err != nil {
		b.Fatal(err)
	}

	var (
		hashes []plumbing.Hash
		total  int64
	)

	err = iter.ForEach(func(obj plumbing.EncodedObject) error {
		hashes = append(hashes, obj.Hash())
		total += obj.Size()

		return nil
	})
	if err != nil {
		b.Fatal(err)
	}

	return storage, hashes, total
}

// BenchmarkEncode writes every object of the pack into a new pack without
// delta search, isolating compression, as push and repack paths do.
func BenchmarkEncode(b *testing.B) {
	for _, p := range packs() {
		storage, hashes, total := loadObjects(b, packData(b, p.url))

		b.Run(p.name, func(b *testing.B) {
			b.SetBytes(total)
			b.ReportAllocs()

			for b.Loop() {
				_, err := packfile.NewEncoder(io.Discard, storage, false).Encode(hashes, 0)
				if err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func writeLoose(b *testing.B, buf *bytes.Buffer, content []byte) {
	b.Helper()

	buf.Reset()
	writer := objfile.NewWriter(buf, format.SHA1)

	err := writer.WriteHeader(plumbing.BlobObject, int64(len(content)))
	if err != nil {
		b.Fatal(err)
	}

	_, err = writer.Write(content)
	if err != nil {
		b.Fatal(err)
	}

	err = writer.Close()
	if err != nil {
		b.Fatal(err)
	}
}

func readLoose(b *testing.B, loose []byte) {
	b.Helper()

	reader, err := objfile.NewReader(bytes.NewReader(loose), format.SHA1)
	if err != nil {
		b.Fatal(err)
	}

	_, _, err = reader.Header()
	if err != nil {
		b.Fatal(err)
	}

	_, err = io.Copy(io.Discard, reader)
	if err != nil {
		b.Fatal(err)
	}

	err = reader.Close()
	if err != nil {
		b.Fatal(err)
	}
}

// BenchmarkObjfile writes and reads back a loose object.
func BenchmarkObjfile(b *testing.B) {
	line := []byte("func main() { fmt.Println(\"hello\") }\n")

	for _, size := range []int{1 << 10, 64 << 10, 1 << 20} {
		content := bytes.Repeat(line, size/len(line)+1)[:size]

		var buf bytes.Buffer

		writeLoose(b, &buf, content)
		loose := bytes.Clone(buf.Bytes())

		b.Run(fmt.Sprintf("write/%d", size), func(b *testing.B) {
			b.SetBytes(int64(size))
			b.ReportAllocs()

			for b.Loop() {
				writeLoose(b, &buf, content)
			}
		})

		b.Run(fmt.Sprintf("read/%d", size), func(b *testing.B) {
			b.SetBytes(int64(size))
			b.ReportAllocs()

			for b.Loop() {
				readLoose(b, loose)
			}
		})
	}
}
