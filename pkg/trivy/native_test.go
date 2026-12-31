package trivy

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/container-registry/harbor-scanner-trivy/pkg/etc"
	"github.com/container-registry/harbor-scanner-trivy/pkg/ext"
	"github.com/container-registry/harbor-scanner-trivy/pkg/http/api"
	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	"github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/fake"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/static"
	"github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func nativeRPMImage(t *testing.T, content []byte) *fake.FakeImage {
	t.Helper()
	digest, _, err := v1.SHA256(strings.NewReader(string(content)))
	require.NoError(t, err)
	layer := static.NewLayer(content, types.MediaType(api.MediaTypeRPM))
	img := &fake.FakeImage{}
	img.ManifestReturns(&v1.Manifest{
		SchemaVersion: 2,
		MediaType:     types.OCIManifestSchema1,
		ArtifactType:  api.MimeTypeHarborRPMPackageV1.String(),
		Layers: []v1.Descriptor{{
			MediaType: types.MediaType(api.MediaTypeRPM),
			Size:      int64(len(content)),
			Digest:    digest,
		}},
	}, nil)
	img.LayersReturns([]v1.Layer{layer}, nil)
	return img
}

func nativeAPKImage(t *testing.T, content []byte) *fake.FakeImage {
	t.Helper()
	digest, _, err := v1.SHA256(strings.NewReader(string(content)))
	require.NoError(t, err)
	layer := static.NewLayer(content, types.MediaType(api.MediaTypeAPK))
	img := &fake.FakeImage{}
	img.ManifestReturns(&v1.Manifest{
		SchemaVersion: 2,
		MediaType:     types.OCIManifestSchema1,
		ArtifactType:  api.MimeTypeHarborAPKPackageV1.String(),
		Layers: []v1.Descriptor{{
			MediaType: types.MediaType(api.MediaTypeAPK),
			Size:      int64(len(content)),
			Digest:    digest,
		}},
	}, nil)
	img.LayersReturns([]v1.Layer{layer}, nil)
	return img
}

func nativeAmbassador(img *fake.FakeImage) *ext.MockAmbassador {
	ambassador := ext.NewMockAmbassador()
	ambassador.On("RemoteImage", mock.Anything, mock.Anything).Return(img, nil)
	return ambassador
}

func TestNewNativeRPMPackageTarget(t *testing.T) {
	content := []byte("standalone rpm bytes")
	nativeMIME := api.MimeTypeHarborRPMPackageV1.String()
	imageRef := ImageRef{Name: "registry.local:5000/library/team@sha256:" + strings.Repeat("a", 64), Auth: NoAuth{}, NonSSL: true}

	t.Run("downloads and verifies raw RPM blob", func(t *testing.T) {
		img := nativeRPMImage(t, content)
		ambassador := nativeAmbassador(img)
		root := testRoot(t)
		target, err := newNativePackageTarget(context.Background(), imageRef, nativeMIME, etc.Trivy{CacheDir: t.TempDir()}, ambassador, root)
		require.NoError(t, err)
		require.Equal(t, TargetFilesystem, target.kind)
		require.NotEmpty(t, target.cleanupDir)
		require.Equal(t, filepath.Join(target.cleanupDir, "package.rpm"), target.filePath)
		require.True(t, strings.HasPrefix(target.cleanupDir, root.Path()))
		info, err := os.Stat(target.filePath)
		require.NoError(t, err)
		require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
		got, err := os.ReadFile(target.filePath)
		require.NoError(t, err)
		require.Equal(t, content, got)
		require.Equal(t, NoAuth{}, target.Auth())
		require.NoError(t, target.Clean())
		require.NoDirExists(t, target.cleanupDir)
		require.Empty(t, entries(t, root.Path()))
	})

	reject := []struct {
		name       string
		mutate     func(*fake.FakeImage)
		category   ScanErrorCategory
		detailPart string
	}{
		{
			name: "artifactType mismatch",
			mutate: func(img *fake.FakeImage) {
				img.ManifestReturns(&v1.Manifest{
					ArtifactType: "application/vnd.harbor.rpm.package.v2",
					Layers: []v1.Descriptor{{
						MediaType: types.MediaType(api.MediaTypeRPM),
						Size:      int64(len(content)),
						Digest:    mustHash(t, content),
					}},
				}, nil)
			},
			category:   ErrCategoryUnsupportedArtifact,
			detailPart: "does not match requested mime type",
		},
		{
			name: "missing layer",
			mutate: func(img *fake.FakeImage) {
				img.ManifestReturns(&v1.Manifest{
					ArtifactType: nativeMIME,
				}, nil)
			},
			category:   ErrCategoryUnsupportedArtifact,
			detailPart: "exactly one layer",
		},
		{
			name: "multiple layers",
			mutate: func(img *fake.FakeImage) {
				img.ManifestReturns(&v1.Manifest{
					ArtifactType: nativeMIME,
					Layers: []v1.Descriptor{
						{MediaType: types.MediaType(api.MediaTypeRPM), Size: int64(len(content)), Digest: mustHash(t, content)},
						{MediaType: types.MediaType(api.MediaTypeRPM), Size: int64(len(content)), Digest: mustHash(t, content)},
					},
				}, nil)
			},
			category:   ErrCategoryUnsupportedArtifact,
			detailPart: "exactly one layer",
		},
		{
			name: "wrong layer media type",
			mutate: func(img *fake.FakeImage) {
				img.ManifestReturns(&v1.Manifest{
					ArtifactType: nativeMIME,
					Layers: []v1.Descriptor{{
						MediaType: types.OCILayer,
						Size:      int64(len(content)),
						Digest:    mustHash(t, content),
					}},
				}, nil)
			},
			category:   ErrCategoryUnsupportedArtifact,
			detailPart: "layer media type",
		},
		{
			name: "invalid digest",
			mutate: func(img *fake.FakeImage) {
				img.ManifestReturns(&v1.Manifest{
					ArtifactType: nativeMIME,
					Layers: []v1.Descriptor{{
						MediaType: types.MediaType(api.MediaTypeRPM),
						Size:      int64(len(content)),
						Digest:    v1.Hash{Algorithm: "sha256", Hex: "not-hex"},
					}},
				}, nil)
			},
			category:   ErrCategoryUnsupportedArtifact,
			detailPart: "invalid native RPM layer digest",
		},
		{
			name: "zero size",
			mutate: func(img *fake.FakeImage) {
				img.ManifestReturns(&v1.Manifest{
					ArtifactType: nativeMIME,
					Layers: []v1.Descriptor{{
						MediaType: types.MediaType(api.MediaTypeRPM),
						Size:      0,
						Digest:    mustHash(t, content),
					}},
				}, nil)
			},
			category:   ErrCategoryUnsupportedArtifact,
			detailPart: "invalid native RPM layer size",
		},
		{
			name: "oversized",
			mutate: func(img *fake.FakeImage) {
				img.ManifestReturns(&v1.Manifest{
					ArtifactType: nativeMIME,
					Layers: []v1.Descriptor{{
						MediaType: types.MediaType(api.MediaTypeRPM),
						Size:      maxNativePackageSize + 1,
						Digest:    mustHash(t, content),
					}},
				}, nil)
			},
			category:   ErrCategoryUnsupportedArtifact,
			detailPart: "exceeds limit",
		},
		{
			name: "size mismatch",
			mutate: func(img *fake.FakeImage) {
				img.ManifestReturns(&v1.Manifest{
					ArtifactType: nativeMIME,
					Layers: []v1.Descriptor{{
						MediaType: types.MediaType(api.MediaTypeRPM),
						Size:      int64(len(content) + 1),
						Digest:    mustHash(t, content),
					}},
				}, nil)
			},
			category:   ErrCategoryUnscannable,
			detailPart: "size mismatch",
		},
		{
			name: "digest mismatch",
			mutate: func(img *fake.FakeImage) {
				img.ManifestReturns(&v1.Manifest{
					ArtifactType: nativeMIME,
					Layers: []v1.Descriptor{{
						MediaType: types.MediaType(api.MediaTypeRPM),
						Size:      int64(len(content)),
						Digest:    v1.Hash{Algorithm: "sha256", Hex: strings.Repeat("0", 64)},
					}},
				}, nil)
			},
			category:   ErrCategoryUnscannable,
			detailPart: "digest mismatch",
		},
	}
	for _, tc := range reject {
		t.Run(tc.name, func(t *testing.T) {
			img := nativeRPMImage(t, content)
			tc.mutate(img)
			root := testRoot(t)
			_, err := newNativePackageTarget(context.Background(), imageRef, nativeMIME, etc.Trivy{}, nativeAmbassador(img), root)
			require.Error(t, err)
			var scanErr *ScanError
			require.ErrorAs(t, err, &scanErr)
			assert.Equal(t, tc.category, scanErr.Category)
			assert.Contains(t, scanErr.Detail, tc.detailPart)
			assert.False(t, scanErr.Retryable)
			assert.Empty(t, entries(t, root.Path()), "failed target must clean its temp directory")
		})
	}
}

func mustHash(t *testing.T, content []byte) v1.Hash {
	t.Helper()
	h, _, err := v1.SHA256(strings.NewReader(string(content)))
	require.NoError(t, err)
	return h
}

func entries(t *testing.T, dir string) []string {
	t.Helper()
	items, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	require.NoError(t, err)
	names := make([]string, 0, len(items))
	for _, item := range items {
		names = append(names, item.Name())
	}
	return names
}

func TestNewNativeRPMPackageTargetUsesRegistryAuth(t *testing.T) {
	content := minimalRPM("tree", "2.2.1", "2.fc43", "x86_64", "Fedora Project")
	inner := registry.New()
	var authenticated atomic.Bool
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		if !ok || user != "user" || pass != "secret" {
			w.Header().Set("WWW-Authenticate", `Basic realm="test"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		authenticated.Store(true)
		inner.ServeHTTP(w, r)
	}))
	defer ts.Close()
	host := strings.TrimPrefix(ts.URL, "http://")
	repo, err := name.NewRepository(host + "/private/rpm")
	require.NoError(t, err)
	layer := static.NewLayer(content, types.MediaType(api.MediaTypeRPM))
	img, err := mutate.Append(empty.Image, mutate.Addendum{
		Layer:     layer,
		MediaType: types.MediaType(api.MediaTypeRPM),
	})
	require.NoError(t, err)
	img = mutate.MediaType(img, types.OCIManifestSchema1)
	img = mutate.ArtifactType(img, api.MimeTypeHarborRPMPackageV1.String()).(v1.Image)
	digest, err := img.Digest()
	require.NoError(t, err)
	require.NoError(t, remote.Write(repo.Digest(digest.String()), img, remote.WithAuth(&authn.Basic{
		Username: "user",
		Password: "secret",
	})))

	root := testRoot(t)
	target, err := newNativePackageTarget(context.Background(), ImageRef{
		Name:   repo.String() + "@" + digest.String(),
		Auth:   BasicAuth{Username: "user", Password: "secret"},
		NonSSL: true,
	}, api.MimeTypeHarborRPMPackageV1.String(), etc.Trivy{}, ext.DefaultAmbassador, root)
	require.NoError(t, err)
	t.Cleanup(func() { _ = target.Clean() })
	require.True(t, authenticated.Load(), "registry must receive the request credentials")
	got, err := os.ReadFile(target.filePath)
	require.NoError(t, err)
	require.Equal(t, content, got)
}

func TestValidateNativePackageInventory(t *testing.T) {
	mime := api.MimeTypeHarborRPMPackageV1.String()
	validSPDX := map[string]any{"packages": []any{
		map[string]any{"name": "root", "SPDXID": "SPDXRef-Filesystem-1"},
		map[string]any{
			"name": "tree",
			"externalRefs": []any{
				map[string]any{"referenceType": "purl", "referenceLocator": "pkg:rpm/fedora/tree@2.2.1-2.fc43?arch=x86_64"},
			},
		},
	}}
	validCDX := map[string]any{"components": []any{
		map[string]any{"name": "tree", "type": "library", "purl": "pkg:rpm/fedora/tree@2.2.1-2.fc43?arch=x86_64"},
	}}
	emptySPDX := map[string]any{"packages": []any{map[string]any{"name": "root", "SPDXID": "SPDXRef-Filesystem-1"}}}
	emptyCDX := map[string]any{"components": []any{}}

	require.NoError(t, validateNativePackageInventory(mime, FormatSPDX, validSPDX))
	require.NoError(t, validateNativePackageInventory(mime, FormatCycloneDX, validCDX))
	for _, tc := range []struct {
		name   string
		format Format
		doc    any
	}{
		{"empty spdx", FormatSPDX, emptySPDX},
		{"empty cyclonedx", FormatCycloneDX, emptyCDX},
		{"not object", FormatSPDX, []any{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := validateNativePackageInventory(mime, tc.format, tc.doc)
			require.Error(t, err)
		})
	}
}

func gzipTarMember(t *testing.T, name string, content []byte) []byte {
	t.Helper()
	var raw bytes.Buffer
	tw := tar.NewWriter(&raw)
	require.NoError(t, tw.WriteHeader(&tar.Header{
		Name:     name,
		Mode:     0o644,
		Size:     int64(len(content)),
		Typeflag: tar.TypeReg,
	}))
	_, err := tw.Write(content)
	require.NoError(t, err)
	require.NoError(t, tw.Close())

	var out bytes.Buffer
	gz := gzip.NewWriter(&out)
	_, err = gz.Write(raw.Bytes())
	require.NoError(t, err)
	require.NoError(t, gz.Close())
	return out.Bytes()
}

func apkPackageWithControl(t *testing.T, control []byte) []byte {
	t.Helper()
	var out []byte
	out = append(out, gzipTarMember(t, ".SIGN.RSA.test", []byte("signature"))...)
	out = append(out, gzipTarMember(t, ".PKGINFO", control)...)
	out = append(out, gzipTarMember(t, "usr/bin/tree", []byte("binary"))...)
	return out
}

func minimalAPK(t *testing.T, name, version, arch, origin string) []byte {
	t.Helper()
	control := fmt.Sprintf("# Generated by test\npkgname = %s\npkgver = %s\narch = %s\norigin = %s\n",
		name, version, arch, origin)
	return apkPackageWithControl(t, []byte(control))
}

func minimalRPM(name, version, release, arch, vendor string) []byte {
	lead := make([]byte, 96)
	copy(lead, []byte{0xed, 0xab, 0xee, 0xdb})
	lead[4], lead[5] = 3, 0
	binary.BigEndian.PutUint16(lead[6:8], 0)
	copy(lead[10:], name+"-"+version+"-"+release)
	binary.BigEndian.PutUint16(lead[76:78], 1)
	binary.BigEndian.PutUint16(lead[78:80], 1)

	type tagEntry struct {
		tag   uint32
		typ   uint32
		value string
		count uint32
	}
	const (
		tagString = 6
		tagInt32  = 4
	)
	buildHeader := func(entries []tagEntry) []byte {
		var data, index []byte
		for _, entry := range entries {
			offset := uint32(len(data))
			if entry.typ == tagString {
				data = append(data, []byte(entry.value)...)
				data = append(data, 0)
			} else {
				data = append(data, entry.value...)
			}
			index = binary.BigEndian.AppendUint32(index, entry.tag)
			index = binary.BigEndian.AppendUint32(index, entry.typ)
			index = binary.BigEndian.AppendUint32(index, offset)
			index = binary.BigEndian.AppendUint32(index, entry.count)
		}
		header := binary.BigEndian.AppendUint32(nil, 0x8eade801)
		header = binary.BigEndian.AppendUint32(header, 0)
		header = binary.BigEndian.AppendUint32(header, uint32(len(entries)))
		header = binary.BigEndian.AppendUint32(header, uint32(len(data)))
		header = append(header, index...)
		header = append(header, data...)
		for len(header)%8 != 0 {
			header = append(header, 0)
		}
		return header
	}
	intEntry := func(tag uint32, value uint32) tagEntry {
		raw := binary.BigEndian.AppendUint32(nil, value)
		return tagEntry{tag: tag, typ: tagInt32, value: string(raw), count: 1}
	}
	main := buildHeader([]tagEntry{
		{tag: 1000, typ: tagString, value: name, count: 1},
		{tag: 1001, typ: tagString, value: version, count: 1},
		{tag: 1002, typ: tagString, value: release, count: 1},
		intEntry(1003, 0),
		{tag: 1004, typ: tagString, value: "test package", count: 1},
		{tag: 1005, typ: tagString, value: "test package", count: 1},
		intEntry(1006, 1700000000),
		{tag: 1007, typ: tagString, value: "localhost", count: 1},
		intEntry(1009, 100),
		{tag: 1011, typ: tagString, value: vendor, count: 1},
		{tag: 1014, typ: tagString, value: "GPL-2.0-or-later", count: 1},
		{tag: 1016, typ: tagString, value: "Unspecified", count: 1},
		{tag: 1021, typ: tagString, value: "linux", count: 1},
		{tag: 1022, typ: tagString, value: arch, count: 1},
		{tag: 1044, typ: tagString, value: name + "-src-" + version + "-" + release + ".src.rpm", count: 1},
	})
	out := append([]byte{}, lead...)
	out = append(out, buildHeader(nil)...)
	out = append(out, main...)
	return out
}

func TestWrapper_NativeRPMPackageSBOM(t *testing.T) {
	nativeMIME := api.MimeTypeHarborRPMPackageV1.String()
	content := []byte("standalone rpm bytes")
	spdxReport := `{
  "spdxVersion": "SPDX-2.3",
  "packages": [
    {
      "name": "tree",
      "externalRefs": [
        {
          "referenceCategory": "PACKAGE-MANAGER",
          "referenceType": "purl",
          "referenceLocator": "pkg:rpm/fedora/tree@2.2.1-2.fc43?arch=x86_64"
        }
      ]
    }
  ]
}`

	runScan := func(t *testing.T, report string) (Report, *ext.MockAmbassador, *TempRoot) {
		t.Helper()
		img := nativeRPMImage(t, content)
		root := testRoot(t)
		reportsDir := t.TempDir()
		reportPath := filepath.Join(reportsDir, "native_report.json")
		require.NoError(t, os.WriteFile(reportPath, []byte(report), 0o600))

		ambassador := nativeAmbassador(img)
		ambassador.On("Environ").Return([]string{"TRIVY_EXPERIMENTAL_RPM_ARCHIVE=false", "KEEP=yes"})
		ambassador.On("LookPath", "trivy").Return("/usr/local/bin/trivy", nil)
		reportFile, err := os.Open(reportPath)
		require.NoError(t, err)
		ambassador.On("TempFile", reportsDir, mock.Anything).Return(reportFile, nil)

		var args []string
		var env []string
		ambassador.On("RunCmd", mock.MatchedBy(func(cmd *exec.Cmd) bool {
			args = cmd.Args
			env = cmd.Env
			return true
		})).Run(func(args mock.Arguments) {
			cmd := args.Get(0).(*exec.Cmd)
			path := cmd.Args[len(cmd.Args)-1]
			require.True(t, strings.HasSuffix(path, ".rpm"), path)
			require.FileExists(t, path)
			got, err := os.ReadFile(path)
			require.NoError(t, err)
			require.Equal(t, content, got)
		}).Return([]byte{}, []byte{}, nil)

		w := NewWrapper(etc.Trivy{
			ReportsDir:       reportsDir,
			CacheDir:         t.TempDir(),
			Scanners:         "vuln",
			VulnType:         "os,library",
			Severity:         "UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL",
			Timeout:          30 * time.Second,
			SkipVersionCheck: true,
			DisableTelemetry: true,
		}, ambassador, root)
		got, err := w.Scan(context.Background(), ImageRef{
			Name:   "registry.local:5000/library/team@sha256:" + strings.Repeat("a", 64),
			Auth:   NoAuth{},
			NonSSL: true,
		}, ScanOption{Format: FormatSPDX, ArtifactMIMEType: nativeMIME})
		require.NoError(t, err)

		require.NotEmpty(t, args)
		require.Equal(t, "fs", args[1])
		require.Contains(t, args, "spdx-json")
		require.NotContains(t, args, "--scanners")
		require.NotContains(t, args, "--distro")
		require.NotContains(t, args, "--image-src")
		require.NotContains(t, args, "--max-image-size")
		require.Contains(t, env, "TRIVY_EXPERIMENTAL_RPM_ARCHIVE=true")
		count := 0
		for _, entry := range env {
			if strings.HasPrefix(entry, "TRIVY_EXPERIMENTAL_RPM_ARCHIVE=") {
				count++
			}
		}
		require.Equal(t, 1, count)
		require.Contains(t, env, "KEEP=yes")
		require.Empty(t, entries(t, root.Path()), "temp package and child directory must be cleaned up")
		return got, ambassador, root
	}

	t.Run("returns real SBOM report and cleans temp files", func(t *testing.T) {
		report, ambassador, _ := runScan(t, spdxReport)
		require.NotNil(t, report.SBOM)
		ambassador.AssertExpectations(t)
	})

	t.Run("fails on zero inventory", func(t *testing.T) {
		img := nativeRPMImage(t, content)
		root := testRoot(t)
		reportsDir := t.TempDir()
		reportPath := filepath.Join(reportsDir, "empty_report.json")
		require.NoError(t, os.WriteFile(reportPath, []byte(`{"spdxVersion":"SPDX-2.3","packages":[]}`), 0o600))
		ambassador := nativeAmbassador(img)
		ambassador.On("Environ").Return([]string{})
		ambassador.On("LookPath", "trivy").Return("/usr/local/bin/trivy", nil)
		reportFile, err := os.Open(reportPath)
		require.NoError(t, err)
		ambassador.On("TempFile", reportsDir, mock.Anything).Return(reportFile, nil)
		ambassador.On("RunCmd", mock.Anything).Return([]byte{}, []byte{}, nil)

		w := NewWrapper(etc.Trivy{
			ReportsDir: reportsDir,
			CacheDir:   t.TempDir(),
			Timeout:    30 * time.Second,
		}, ambassador, root)
		_, err = w.Scan(context.Background(), ImageRef{
			Name:   "registry.local:5000/library/team@sha256:" + strings.Repeat("a", 64),
			Auth:   NoAuth{},
			NonSSL: true,
		}, ScanOption{Format: FormatSPDX, ArtifactMIMEType: nativeMIME})
		require.Error(t, err)
		var scanErr *ScanError
		require.ErrorAs(t, err, &scanErr)
		assert.Equal(t, ErrCategoryUnscannable, scanErr.Category)
		assert.False(t, scanErr.Retryable)
		assert.Contains(t, scanErr.Detail, "zero RPM package inventory")
		assert.Empty(t, entries(t, root.Path()))
		ambassador.AssertExpectations(t)
	})

	t.Run("refuses non-SBOM native scan", func(t *testing.T) {
		root := testRoot(t)
		ambassador := ext.NewMockAmbassador()
		w := NewWrapper(etc.Trivy{Timeout: 30 * time.Second}, ambassador, root)
		_, err := w.Scan(context.Background(), ImageRef{Name: "registry.local/library/team@sha256:" + strings.Repeat("a", 64)},
			ScanOption{Format: FormatJSON, ArtifactMIMEType: nativeMIME})
		require.Error(t, err)
		var scanErr *ScanError
		require.ErrorAs(t, err, &scanErr)
		assert.Equal(t, ErrCategoryUnsupportedArtifact, scanErr.Category)
		assert.Empty(t, entries(t, root.Path()))
		ambassador.AssertNotCalled(t, "RemoteImage", mock.Anything, mock.Anything)
	})
}

func TestNewNativeAPKPackageTarget(t *testing.T) {
	content := minimalAPK(t, "tree", "2.3.2-r0", "x86_64", "tree")
	nativeMIME := api.MimeTypeHarborAPKPackageV1.String()
	imageRef := ImageRef{Name: "registry.local:5000/library/team@sha256:" + strings.Repeat("a", 64), Auth: NoAuth{}, NonSSL: true}

	t.Run("downloads APK and builds a private installed database", func(t *testing.T) {
		img := nativeAPKImage(t, content)
		ambassador := nativeAmbassador(img)
		root := testRoot(t)
		target, err := newNativePackageTarget(context.Background(), imageRef, nativeMIME, etc.Trivy{CacheDir: t.TempDir()}, ambassador, root)
		require.NoError(t, err)
		require.Equal(t, TargetFilesystem, target.kind)
		require.NotEmpty(t, target.cleanupDir)
		require.True(t, strings.HasPrefix(target.cleanupDir, root.Path()))
		require.Equal(t, filepath.Join(target.cleanupDir, "rootfs"), target.filePath)
		require.NoDirExists(t, filepath.Join(target.filePath, "etc"))
		require.NoFileExists(t, filepath.Join(target.cleanupDir, "package.apk"))

		installedPath := filepath.Join(target.filePath, "lib", "apk", "db", "installed")
		record, err := os.ReadFile(installedPath)
		require.NoError(t, err)
		require.Equal(t, "P:tree\nV:2.3.2-r0\nA:x86_64\no:tree\n\n", string(record))
		info, err := os.Stat(installedPath)
		require.NoError(t, err)
		require.Equal(t, os.FileMode(0o600), info.Mode().Perm())

		require.Equal(t, NoAuth{}, target.Auth())
		require.NoError(t, target.Clean())
		require.NoDirExists(t, target.cleanupDir)
		require.Empty(t, entries(t, root.Path()))
	})

	t.Run("rejects wrong layer media type", func(t *testing.T) {
		img := nativeAPKImage(t, content)
		img.ManifestReturns(&v1.Manifest{
			ArtifactType: nativeMIME,
			Layers: []v1.Descriptor{{
				MediaType: types.MediaType(api.MediaTypeRPM),
				Size:      int64(len(content)),
				Digest:    mustHash(t, content),
			}},
		}, nil)
		root := testRoot(t)
		_, err := newNativePackageTarget(context.Background(), imageRef, nativeMIME, etc.Trivy{}, nativeAmbassador(img), root)
		require.Error(t, err)
		var scanErr *ScanError
		require.ErrorAs(t, err, &scanErr)
		assert.Equal(t, ErrCategoryUnsupportedArtifact, scanErr.Category)
		assert.Contains(t, scanErr.Detail, "native APK layer media type")
		assert.False(t, scanErr.Retryable)
		assert.Empty(t, entries(t, root.Path()))
	})

	t.Run("rejects malformed APK metadata", func(t *testing.T) {
		img := nativeAPKImage(t, []byte("not an apk"))
		root := testRoot(t)
		_, err := newNativePackageTarget(context.Background(), imageRef, nativeMIME, etc.Trivy{}, nativeAmbassador(img), root)
		require.Error(t, err)
		var scanErr *ScanError
		require.ErrorAs(t, err, &scanErr)
		assert.Equal(t, ErrCategoryUnscannable, scanErr.Category)
		assert.Contains(t, scanErr.Detail, "reading APK package metadata")
		assert.False(t, scanErr.Retryable)
		assert.Empty(t, entries(t, root.Path()))
	})
}

func TestAPKInstalledRecord(t *testing.T) {
	record, err := apkInstalledRecord(bytes.NewReader(minimalAPK(t, "tree", "2.3.2-r0", "x86_64", "tree")))
	require.NoError(t, err)
	require.Equal(t, "P:tree\nV:2.3.2-r0\nA:x86_64\no:tree\n\n", string(record))

	t.Run("parses checked-in signed harbor-hello fixture", func(t *testing.T) {
		content, err := os.ReadFile(filepath.Join("testdata", "harbor-hello-1.0.0-r0.apk"))
		require.NoError(t, err)
		record, err := apkInstalledRecord(bytes.NewReader(content))
		require.NoError(t, err)
		require.Equal(t, "P:harbor-hello\nV:1.0.0-r0\nA:noarch\no:harbor-hello\n\n", string(record))
	})

	for _, tc := range []struct {
		name    string
		content []byte
		errPart string
	}{
		{"not gzip", []byte("not an apk"), "gzip"},
		{"missing pkgver", apkPackageWithControl(t, []byte("pkgname = tree\narch = x86_64\n")), "missing APK name, version or architecture"},
		{"invalid field", apkPackageWithControl(t, []byte("pkgname = tree\npkgver = 2.3.2-r0\narch = x86_64;rm\n")), `invalid APK field "arch"`},
		{"duplicate field", apkPackageWithControl(t, []byte("pkgname = tree\npkgname = tree2\npkgver = 2.3.2-r0\narch = x86_64\n")), `invalid APK field "pkgname"`},
		{"missing control record", gzipTarMember(t, "usr/bin/tree", []byte("binary")), "missing APK control record"},
		{"oversized control member", apkPackageWithControl(t, bytes.Repeat([]byte("x"), maxAPKControlSize+1)), "APK control member exceeds limit"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.name == "not gzip" {
				_, err := apkInstalledRecord(bytes.NewReader(tc.content))
				require.Error(t, err)
				return
			}
			if tc.name == "missing control record" {
				// Two gzip members without .PKGINFO exhausts the bounded member scan.
				content := append(gzipTarMember(t, "usr/bin/tree", []byte("binary")), gzipTarMember(t, "usr/bin/tree", []byte("binary"))...)
				_, err := apkInstalledRecord(bytes.NewReader(content))
				require.ErrorContains(t, err, tc.errPart)
				return
			}
			_, err := apkInstalledRecord(bytes.NewReader(tc.content))
			require.ErrorContains(t, err, tc.errPart)
		})
	}
}

func TestNewNativeAPKPackageTargetUsesRegistryAuth(t *testing.T) {
	content := minimalAPK(t, "tree", "2.3.2-r0", "x86_64", "tree")
	inner := registry.New()
	var authenticated atomic.Bool
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		if !ok || user != "user" || pass != "secret" {
			w.Header().Set("WWW-Authenticate", `Basic realm="test"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		authenticated.Store(true)
		inner.ServeHTTP(w, r)
	}))
	defer ts.Close()
	host := strings.TrimPrefix(ts.URL, "http://")
	repo, err := name.NewRepository(host + "/private/apk")
	require.NoError(t, err)
	layer := static.NewLayer(content, types.MediaType(api.MediaTypeAPK))
	img, err := mutate.Append(empty.Image, mutate.Addendum{
		Layer:     layer,
		MediaType: types.MediaType(api.MediaTypeAPK),
	})
	require.NoError(t, err)
	img = mutate.MediaType(img, types.OCIManifestSchema1)
	img = mutate.ArtifactType(img, api.MimeTypeHarborAPKPackageV1.String()).(v1.Image)
	digest, err := img.Digest()
	require.NoError(t, err)
	require.NoError(t, remote.Write(repo.Digest(digest.String()), img, remote.WithAuth(&authn.Basic{
		Username: "user",
		Password: "secret",
	})))

	root := testRoot(t)
	target, err := newNativePackageTarget(context.Background(), ImageRef{
		Name:   repo.String() + "@" + digest.String(),
		Auth:   BasicAuth{Username: "user", Password: "secret"},
		NonSSL: true,
	}, api.MimeTypeHarborAPKPackageV1.String(), etc.Trivy{}, ext.DefaultAmbassador, root)
	require.NoError(t, err)
	t.Cleanup(func() { _ = target.Clean() })
	require.True(t, authenticated.Load(), "registry must receive the request credentials")
	record, err := os.ReadFile(filepath.Join(target.filePath, "lib", "apk", "db", "installed"))
	require.NoError(t, err)
	require.Contains(t, string(record), "P:tree\nV:2.3.2-r0\n")
}

func TestValidateNativeAPKPackageInventory(t *testing.T) {
	mime := api.MimeTypeHarborAPKPackageV1.String()
	validSPDX := map[string]any{"packages": []any{
		map[string]any{"name": "root", "SPDXID": "SPDXRef-Filesystem-1"},
		map[string]any{
			"name":        "tree",
			"versionInfo": "2.3.2-r0",
			"externalRefs": []any{
				map[string]any{"referenceType": "purl", "referenceLocator": "pkg:apk/alpine/tree@2.3.2-r0?arch=x86_64"},
			},
		},
	}}
	validSPDXNoPurl := map[string]any{"packages": []any{
		map[string]any{
			"name":        "tree",
			"versionInfo": "2.3.2-r0",
			"annotations": []any{
				map[string]any{"comment": "PkgID: tree@2.3.2-r0"},
			},
		},
	}}
	validCDX := map[string]any{"components": []any{
		map[string]any{"name": "tree", "type": "library", "version": "2.3.2-r0", "purl": "pkg:apk/alpine/tree@2.3.2-r0"},
	}}
	validCDXNoPurl := map[string]any{"components": []any{
		map[string]any{
			"name":    "tree",
			"type":    "library",
			"version": "2.3.2-r0",
			"properties": []any{
				map[string]any{"name": "aquasecurity:trivy:PkgID", "value": "tree@2.3.2-r0"},
			},
		},
	}}

	require.NoError(t, validateNativePackageInventory(mime, FormatSPDX, validSPDX))
	require.NoError(t, validateNativePackageInventory(mime, FormatSPDX, validSPDXNoPurl))
	require.NoError(t, validateNativePackageInventory(mime, FormatCycloneDX, validCDX))
	require.NoError(t, validateNativePackageInventory(mime, FormatCycloneDX, validCDXNoPurl))

	for _, tc := range []struct {
		name   string
		format Format
		doc    any
	}{
		{"empty spdx", FormatSPDX, map[string]any{"packages": []any{}}},
		{"empty cyclonedx", FormatCycloneDX, map[string]any{"components": []any{}}},
		{"missing version", FormatCycloneDX, map[string]any{"components": []any{
			map[string]any{"name": "tree", "type": "library", "purl": "pkg:apk/alpine/tree@2.3.2-r0"},
		}}},
		{"wrong package type", FormatSPDX, map[string]any{"packages": []any{
			map[string]any{
				"name":        "tree",
				"versionInfo": "2.3.2-r0",
				"externalRefs": []any{
					map[string]any{"referenceType": "purl", "referenceLocator": "pkg:rpm/fedora/tree@2.3.2-r0"},
				},
			},
		}}},
		{"not object", FormatSPDX, []any{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := validateNativePackageInventory(mime, tc.format, tc.doc)
			require.Error(t, err)
		})
	}
}

func TestWrapper_NativeAPKPackageSBOM(t *testing.T) {
	nativeMIME := api.MimeTypeHarborAPKPackageV1.String()
	content := minimalAPK(t, "tree", "2.3.2-r0", "x86_64", "tree")
	spdxReport := `{
  "spdxVersion": "SPDX-2.3",
  "packages": [
    {
      "name": "tree",
      "versionInfo": "2.3.2-r0",
      "annotations": [
        {"comment": "PkgID: tree@2.3.2-r0"}
      ]
    }
  ]
}`

	runScan := func(t *testing.T, report string) (Report, *ext.MockAmbassador, *TempRoot) {
		t.Helper()
		img := nativeAPKImage(t, content)
		root := testRoot(t)
		reportsDir := t.TempDir()
		reportPath := filepath.Join(reportsDir, "native_report.json")
		require.NoError(t, os.WriteFile(reportPath, []byte(report), 0o600))

		ambassador := nativeAmbassador(img)
		ambassador.On("Environ").Return([]string{"TRIVY_EXPERIMENTAL_RPM_ARCHIVE=false", "KEEP=yes"})
		ambassador.On("LookPath", "trivy").Return("/usr/local/bin/trivy", nil)
		reportFile, err := os.Open(reportPath)
		require.NoError(t, err)
		ambassador.On("TempFile", reportsDir, mock.Anything).Return(reportFile, nil)

		var args []string
		var env []string
		ambassador.On("RunCmd", mock.MatchedBy(func(cmd *exec.Cmd) bool {
			args = cmd.Args
			env = cmd.Env
			return true
		})).Run(func(args mock.Arguments) {
			cmd := args.Get(0).(*exec.Cmd)
			path := cmd.Args[len(cmd.Args)-1]
			info, err := os.Stat(path)
			require.NoError(t, err)
			require.True(t, info.IsDir(), path)
			require.FileExists(t, filepath.Join(path, "lib", "apk", "db", "installed"))
			require.NoFileExists(t, filepath.Join(filepath.Dir(path), "package.apk"))
		}).Return([]byte{}, []byte{}, nil)

		w := NewWrapper(etc.Trivy{
			ReportsDir:       reportsDir,
			CacheDir:         t.TempDir(),
			Scanners:         "vuln",
			VulnType:         "os,library",
			Severity:         "UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL",
			Timeout:          30 * time.Second,
			SkipVersionCheck: true,
			DisableTelemetry: true,
		}, ambassador, root)
		got, err := w.Scan(context.Background(), ImageRef{
			Name:   "registry.local:5000/library/team@sha256:" + strings.Repeat("a", 64),
			Auth:   NoAuth{},
			NonSSL: true,
		}, ScanOption{Format: FormatSPDX, ArtifactMIMEType: nativeMIME})
		require.NoError(t, err)

		require.NotEmpty(t, args)
		require.Equal(t, "fs", args[1])
		require.Contains(t, args, "spdx-json")
		require.NotContains(t, args, "--scanners")
		require.NotContains(t, args, "--distro")
		require.NotContains(t, args, "--image-src")
		require.NotContains(t, args, "--max-image-size")
		require.Contains(t, env, "TRIVY_EXPERIMENTAL_RPM_ARCHIVE=false")
		require.NotContains(t, env, "TRIVY_EXPERIMENTAL_RPM_ARCHIVE=true")
		require.Contains(t, env, "KEEP=yes")
		require.Empty(t, entries(t, root.Path()), "temp package and child directory must be cleaned up")
		return got, ambassador, root
	}

	t.Run("returns real SBOM report and cleans temp files", func(t *testing.T) {
		report, ambassador, _ := runScan(t, spdxReport)
		require.NotNil(t, report.SBOM)
		ambassador.AssertExpectations(t)
	})

	t.Run("fails on zero inventory", func(t *testing.T) {
		img := nativeAPKImage(t, content)
		root := testRoot(t)
		reportsDir := t.TempDir()
		reportPath := filepath.Join(reportsDir, "empty_report.json")
		require.NoError(t, os.WriteFile(reportPath, []byte(`{"spdxVersion":"SPDX-2.3","packages":[]}`), 0o600))
		ambassador := nativeAmbassador(img)
		ambassador.On("Environ").Return([]string{})
		ambassador.On("LookPath", "trivy").Return("/usr/local/bin/trivy", nil)
		reportFile, err := os.Open(reportPath)
		require.NoError(t, err)
		ambassador.On("TempFile", reportsDir, mock.Anything).Return(reportFile, nil)
		ambassador.On("RunCmd", mock.Anything).Return([]byte{}, []byte{}, nil)

		w := NewWrapper(etc.Trivy{
			ReportsDir: reportsDir,
			CacheDir:   t.TempDir(),
			Timeout:    30 * time.Second,
		}, ambassador, root)
		_, err = w.Scan(context.Background(), ImageRef{
			Name:   "registry.local:5000/library/team@sha256:" + strings.Repeat("a", 64),
			Auth:   NoAuth{},
			NonSSL: true,
		}, ScanOption{Format: FormatSPDX, ArtifactMIMEType: nativeMIME})
		require.Error(t, err)
		var scanErr *ScanError
		require.ErrorAs(t, err, &scanErr)
		assert.Equal(t, ErrCategoryUnscannable, scanErr.Category)
		assert.False(t, scanErr.Retryable)
		assert.Contains(t, scanErr.Detail, "zero APK package inventory")
		assert.Empty(t, entries(t, root.Path()))
		ambassador.AssertExpectations(t)
	})

	t.Run("refuses non-SBOM native APK scan", func(t *testing.T) {
		root := testRoot(t)
		ambassador := ext.NewMockAmbassador()
		w := NewWrapper(etc.Trivy{Timeout: 30 * time.Second}, ambassador, root)
		_, err := w.Scan(context.Background(), ImageRef{Name: "registry.local/library/team@sha256:" + strings.Repeat("a", 64)},
			ScanOption{Format: FormatJSON, ArtifactMIMEType: nativeMIME})
		require.Error(t, err)
		var scanErr *ScanError
		require.ErrorAs(t, err, &scanErr)
		assert.Equal(t, ErrCategoryUnsupportedArtifact, scanErr.Category)
		assert.Contains(t, scanErr.Detail, "native APK package artifacts support only SBOM reports")
		assert.Empty(t, entries(t, root.Path()))
		ambassador.AssertNotCalled(t, "RemoteImage", mock.Anything, mock.Anything)
	})
}
