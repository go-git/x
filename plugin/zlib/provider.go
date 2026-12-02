package zlib

import (
	"io"

	"github.com/go-git/go-git/v6/x/plugin"
)

// Provider is a go-git zlib provider backed by this package. Register it
// during init, before go-git first resolves the zlib plugin:
//
//	plugin.Register(plugin.Zlib(), func() plugin.ZlibProvider {
//		return zlib.NewProvider()
//	})
type Provider struct{}

// NewProvider returns a new Provider.
func NewProvider() *Provider {
	return &Provider{}
}

// NewReader returns a reader decompressing the zlib stream read from src.
//
//nolint:ireturn // the go-git plugin.ZlibProvider interface requires this signature.
func (*Provider) NewReader(src io.Reader) (plugin.ZlibReader, error) {
	zreader, err := newReader(src, nil)
	if err != nil {
		return nil, err
	}

	return zreader, nil
}

// NewWriter returns a writer compressing to dst at DefaultCompression.
//
//nolint:ireturn // the go-git plugin.ZlibProvider interface requires this signature.
func (*Provider) NewWriter(dst io.Writer) plugin.ZlibWriter {
	return NewWriter(dst)
}
