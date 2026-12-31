//go:build integration

package trivy

import (
	"context"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/container-registry/harbor-scanner-trivy/pkg/etc"
	"github.com/container-registry/harbor-scanner-trivy/pkg/ext"
	"github.com/container-registry/harbor-scanner-trivy/pkg/http/api"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	"github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/static"
	"github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNativeRPMSBOMWithRealTrivy(t *testing.T) {
	if testing.Short() {
		t.Skip("An integration test")
	}
	if _, err := exec.LookPath("trivy"); err != nil {
		t.Fatalf("trivy binary is required for the real RPM SBOM test: %v", err)
	}

	pushNativeRPM := func(t *testing.T, content []byte) ImageRef {
		t.Helper()
		ts := httptest.NewServer(registry.New())
		t.Cleanup(ts.Close)
		host := strings.TrimPrefix(ts.URL, "http://")
		repo, err := name.NewRepository(host + "/library/team")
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
		require.NoError(t, remote.Write(repo.Digest(digest.String()), img))
		return ImageRef{Name: repo.String() + "@" + digest.String(), Auth: NoAuth{}, NonSSL: true}
	}
	scan := func(t *testing.T, ref ImageRef) (Report, *TempRoot, error) {
		t.Helper()
		root := testRoot(t)
		wrapper := NewWrapper(etc.Trivy{
			CacheDir:         t.TempDir(),
			ReportsDir:       t.TempDir(),
			Scanners:         "vuln",
			VulnType:         "os,library",
			Severity:         "UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL",
			Timeout:          30 * time.Second,
			SkipDBUpdate:     true,
			SkipJavaDBUpdate: true,
			SkipVersionCheck: true,
			DisableTelemetry: true,
		}, ext.DefaultAmbassador, root)
		report, err := wrapper.Scan(context.Background(), ref, ScanOption{
			Format:           FormatCycloneDX,
			ArtifactMIMEType: api.MimeTypeHarborRPMPackageV1.String(),
		})
		return report, root, err
	}

	t.Run("real Trivy fs inventories a standalone RPM", func(t *testing.T) {
		ref := pushNativeRPM(t, minimalRPM("tree", "2.2.1", "2.fc43", "x86_64", "Fedora Project"))
		report, root, err := scan(t, ref)
		require.NoError(t, err)
		doc, ok := report.SBOM.(map[string]any)
		require.True(t, ok)
		components, _ := doc["components"].([]any)
		found := false
		for _, item := range components {
			component, _ := item.(map[string]any)
			if purl, _ := component["purl"].(string); strings.HasPrefix(purl, "pkg:rpm/") && strings.Contains(purl, "tree@2.2.1-2.fc43") {
				found = true
			}
		}
		require.True(t, found, "CycloneDX must contain the RPM package inventory")
		require.Empty(t, entries(t, root.Path()), "temp package and child directory must be cleaned up")
	})

	t.Run("real Trivy fs empty inventory fails", func(t *testing.T) {
		ref := pushNativeRPM(t, []byte("not an rpm"))
		_, root, err := scan(t, ref)
		require.Error(t, err)
		var scanErr *ScanError
		require.ErrorAs(t, err, &scanErr)
		assert.Equal(t, ErrCategoryUnscannable, scanErr.Category)
		assert.False(t, scanErr.Retryable)
		assert.Contains(t, scanErr.Detail, "zero RPM package inventory")
		assert.Empty(t, entries(t, root.Path()))
	})
}

func TestNativeAPKSBOMWithRealTrivy(t *testing.T) {
	if testing.Short() {
		t.Skip("An integration test")
	}
	if _, err := exec.LookPath("trivy"); err != nil {
		t.Fatalf("trivy binary is required for the real APK SBOM test: %v", err)
	}

	pushNativeAPK := func(t *testing.T, content []byte) ImageRef {
		t.Helper()
		ts := httptest.NewServer(registry.New())
		t.Cleanup(ts.Close)
		host := strings.TrimPrefix(ts.URL, "http://")
		repo, err := name.NewRepository(host + "/library/team")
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
		require.NoError(t, remote.Write(repo.Digest(digest.String()), img))
		return ImageRef{Name: repo.String() + "@" + digest.String(), Auth: NoAuth{}, NonSSL: true}
	}
	scan := func(t *testing.T, ref ImageRef, format Format) (Report, *TempRoot, error) {
		t.Helper()
		root := testRoot(t)
		wrapper := NewWrapper(etc.Trivy{
			CacheDir:         t.TempDir(),
			ReportsDir:       t.TempDir(),
			Scanners:         "vuln",
			VulnType:         "os,library",
			Severity:         "UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL",
			Timeout:          30 * time.Second,
			SkipDBUpdate:     true,
			SkipJavaDBUpdate: true,
			SkipVersionCheck: true,
			DisableTelemetry: true,
		}, ext.DefaultAmbassador, root)
		report, err := wrapper.Scan(context.Background(), ref, ScanOption{
			Format:           format,
			ArtifactMIMEType: api.MimeTypeHarborAPKPackageV1.String(),
		})
		return report, root, err
	}
	findCycloneDXPackage := func(t *testing.T, report Report, name, version string) map[string]any {
		t.Helper()
		doc, ok := report.SBOM.(map[string]any)
		require.True(t, ok)
		components, _ := doc["components"].([]any)
		for _, item := range components {
			component, _ := item.(map[string]any)
			if component["name"] == name && component["version"] == version {
				return component
			}
		}
		require.Failf(t, "missing CycloneDX package", "%s@%s", name, version)
		return nil
	}
	findSPDXPackage := func(t *testing.T, report Report, name, version string) map[string]any {
		t.Helper()
		doc, ok := report.SBOM.(map[string]any)
		require.True(t, ok)
		packages, _ := doc["packages"].([]any)
		for _, item := range packages {
			pkg, _ := item.(map[string]any)
			if pkg["name"] == name && pkg["versionInfo"] == version {
				return pkg
			}
		}
		require.Failf(t, "missing SPDX package", "%s@%s", name, version)
		return nil
	}

	t.Run("real Trivy fs inventories a synthetic APK database", func(t *testing.T) {
		ref := pushNativeAPK(t, minimalAPK(t, "tree", "2.3.2-r0", "x86_64", "tree"))
		report, root, err := scan(t, ref, FormatCycloneDX)
		require.NoError(t, err)
		findCycloneDXPackage(t, report, "tree", "2.3.2-r0")
		require.Empty(t, entries(t, root.Path()), "temp package and child directory must be cleaned up")
	})

	t.Run("real Trivy inventories the checked-in signed harbor-hello APK in both SBOM formats", func(t *testing.T) {
		content, err := os.ReadFile(filepath.Join("testdata", "harbor-hello-1.0.0-r0.apk"))
		require.NoError(t, err, "checked-in signed harbor-hello APK fixture must be present")
		ref := pushNativeAPK(t, content)
		for _, tc := range []struct {
			name   string
			format Format
		}{
			{"cyclonedx", FormatCycloneDX},
			{"spdx", FormatSPDX},
		} {
			t.Run(tc.name, func(t *testing.T) {
				report, root, err := scan(t, ref, tc.format)
				require.NoError(t, err)
				if tc.format == FormatCycloneDX {
					component := findCycloneDXPackage(t, report, "harbor-hello", "1.0.0-r0")
					// Without fabricated os-release metadata Trivy marks the
					// package with PkgID/PkgType=none and no pkg:apk purl.
					require.NotContains(t, component, "purl")
					properties, _ := component["properties"].([]any)
					got := map[string]string{}
					for _, item := range properties {
						property, _ := item.(map[string]any)
						name, _ := property["name"].(string)
						value, _ := property["value"].(string)
						got[name] = value
					}
					require.Equal(t, "harbor-hello@1.0.0-r0", got["aquasecurity:trivy:PkgID"])
					require.Equal(t, "none", got["aquasecurity:trivy:PkgType"])
				} else {
					pkg := findSPDXPackage(t, report, "harbor-hello", "1.0.0-r0")
					require.NotContains(t, pkg, "externalRefs")
					annotations, _ := pkg["annotations"].([]any)
					comments := map[string]string{}
					for _, item := range annotations {
						annotation, _ := item.(map[string]any)
						comment, _ := annotation["comment"].(string)
						key, value, _ := strings.Cut(comment, ": ")
						comments[key] = value
					}
					require.Equal(t, "harbor-hello@1.0.0-r0", comments["PkgID"])
					require.Equal(t, "none", comments["PkgType"])
				}
				require.Empty(t, entries(t, root.Path()), "temp package and child directory must be cleaned up")
			})
		}
	})

	t.Run("real Trivy rejects a malformed APK before an empty report", func(t *testing.T) {
		ref := pushNativeAPK(t, []byte("not an apk"))
		_, root, err := scan(t, ref, FormatCycloneDX)
		require.Error(t, err)
		var scanErr *ScanError
		require.ErrorAs(t, err, &scanErr)
		assert.Equal(t, ErrCategoryUnscannable, scanErr.Category)
		assert.False(t, scanErr.Retryable)
		assert.Contains(t, scanErr.Detail, "reading APK package metadata")
		assert.Empty(t, entries(t, root.Path()))
	})
}
