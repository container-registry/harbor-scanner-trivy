//go:build component

package docker

import (
	"archive/tar"
	"bytes"
	"io"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
)

// HardLinkImage returns a Debian 12.4 image with one package, foo 1.2.3-1, laid
// out like an ostree-based image: the content is in object files, and the paths
// Trivy looks for are hard links to them.
func HardLinkImage() (v1.Image, error) {
	const objects = "sysroot/ostree/repo/objects/"
	files := []struct{ object, link, content string }{
		{objects + "06/7d88.file", "etc/debian_version", "12.4\n"},
		{
			objects + "be/3b2b.file", "var/lib/dpkg/status",
			"Package: foo\nStatus: install ok installed\nVersion: 1.2.3-1\nArchitecture: amd64\n" +
				"Maintainer: Nobody <nobody@example.com>\nDescription: test package\n\n",
		},
	}

	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, f := range files {
		if err := tw.WriteHeader(&tar.Header{
			Name: f.object, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(f.content)),
		}); err != nil {
			return nil, err
		}
		if _, err := io.WriteString(tw, f.content); err != nil {
			return nil, err
		}
		if err := tw.WriteHeader(&tar.Header{
			Name: f.link, Typeflag: tar.TypeLink, Linkname: f.object, Mode: 0o644,
		}); err != nil {
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}

	layer, err := tarball.LayerFromOpener(func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(buf.Bytes())), nil
	})
	if err != nil {
		return nil, err
	}
	return mutate.AppendLayers(empty.Image, layer)
}
