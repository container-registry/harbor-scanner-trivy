package trivy

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/container-registry/harbor-scanner-trivy/pkg/etc"
	"github.com/container-registry/harbor-scanner-trivy/pkg/ext"
)

func TestParsePackageURL(t *testing.T) {
	for _, tc := range []struct {
		purl, purlType, name string
	}{
		{"pkg:npm/lodash@4.17.4", "npm", "lodash"},
		{"pkg:npm/%40angular/core@10.0.0", "npm", "@angular/core"},
		{"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", "maven", "org.apache.logging.log4j/log4j-core"},
		{"pkg:golang/github.com/gin-gonic/gin@v1.6.3#binding", "golang", "github.com/gin-gonic/gin"},
		{"pkg:PyPI/jinja2@2.10?extension=whl", "pypi", "jinja2"},
	} {
		t.Run(tc.purl, func(t *testing.T) {
			purlType, name, err := parsePackageURL(tc.purl)
			require.NoError(t, err)
			require.Equal(t, tc.purlType, purlType)
			require.Equal(t, tc.name, name)
		})
	}

	for _, purl := range []string{"", "lodash@4.17.4", "pkg:npm", "pkg:npm/lodash", "pkg:npm/lodash@", "pkg:npm/@4.17.4", "pkg:npm//@1", "pkg:npm/%zz@1"} {
		t.Run("invalid "+purl, func(t *testing.T) {
			_, _, err := parsePackageURL(purl)
			require.Error(t, err)
		})
	}
}

func TestPyPISpellings(t *testing.T) {
	require.Equal(t, []string{"jinja2"}, pypiSpellings("jinja2"))
	require.Equal(t, []string{"products-cmfplone", "products.cmfplone"}, pypiSpellings("Products.CMFPlone"))
	require.Equal(t, []string{"a-b-c", "a-b.c", "a.b-c", "a.b.c"}, pypiSpellings("a-b_c"))
	require.Len(t, pypiSpellings("a-b-c-d-e-f-g"), 64)
	require.Equal(t, []string{"a-b-c-d-e-f-g-h", "a.b.c.d.e.f.g.h"}, pypiSpellings("a-b-c-d-e-f-g-h"))
	require.Equal(t, []string{"a.b-c-d-e-f-g-h", "a-b-c-d-e-f-g-h", "a.b.c.d.e.f.g.h"}, pypiSpellings("A.b_c-d-e-f-g-h"))
	require.Equal(t, []string{"-"}, pypiSpellings("-"))
}

func TestNewPackageTarget_Components(t *testing.T) {
	const purl = "pkg:pypi/oslo-middleware@3.0"
	dashed := cycloneDXComponent{Type: "library", Name: "oslo-middleware", PURL: purl}
	dotted := cycloneDXComponent{Type: "library", Name: "oslo.middleware", PURL: purl}

	for format, want := range map[Format][]cycloneDXComponent{
		FormatJSON:      {dashed, dotted},
		FormatCycloneDX: {dashed},
		FormatSPDX:      {dashed},
	} {
		t.Run(string(format), func(t *testing.T) {
			target, err := newPackageTarget(ImageRef{PackageURL: purl}, etc.Trivy{CacheDir: t.TempDir(), VulnType: "library"}, ext.DefaultAmbassador, format)
			require.NoError(t, err)
			body, err := os.ReadFile(target.filePath)
			require.NoError(t, err)
			var sbom cycloneDX
			require.NoError(t, json.Unmarshal(body, &sbom))
			require.Equal(t, want, sbom.Components)
		})
	}
}

func TestPackageURLTypes(t *testing.T) {
	require.Contains(t, PackageURLTypes(etc.Trivy{VulnType: "os,library"}), "npm")
	require.Empty(t, PackageURLTypes(etc.Trivy{VulnType: "os"}))
}

func TestWrapper_Scan_PackageURL(t *testing.T) {
	const recognized = `{"SchemaVersion":2,"Results":[{"Target":"Node.js","Packages":[{"Name":"lodash"}],"Vulnerabilities":[{"VulnerabilityID":"CVE-2019-10744"}]}]}`
	const repeated = `{"SchemaVersion":2,"Results":[{"Target":"Node.js","Packages":[{"Name":"lodash"}],"Vulnerabilities":[{"VulnerabilityID":"CVE-2019-10744"},{"VulnerabilityID":"CVE-2019-10744"}]}]}`

	for _, tc := range []struct {
		name     string
		purl     string
		vulnType string
		report   string // empty when Trivy must not run
		stderr   string
		wantErr  string
	}{
		{name: "vulnerable package", purl: "pkg:npm/lodash@4.17.4", vulnType: "os,library", report: recognized},
		{name: "one CVE under two spellings", purl: "pkg:npm/lodash@4.17.4", vulnType: "os,library", report: repeated},
		{name: "nothing recognized is not a clean scan", purl: "pkg:npm/lodash@4.17.4", vulnType: "os,library", report: `{"SchemaVersion":2}`, wantErr: "did not recognize"},
		{
			name: "version Trivy cannot parse", purl: "pkg:npm/lodash@v4.17.4", vulnType: "os,library", report: `{"SchemaVersion":2,"Results":[{"Packages":[{"Name":"lodash"}]}]}`,
			stderr: `WARN	Version matching error	err="npm version error (v4.17.4): invalid semantic version"`, wantErr: "cannot compare the version",
		},
		{
			name: "advisory range Trivy cannot parse", purl: "pkg:npm/lodash@4.17.4", vulnType: "os,library", report: recognized,
			stderr: `WARN	Version matching error	err="npm constraint error (<x.y): improper constraint"`,
		},
		{name: "type without advisories", purl: "pkg:nix/openssl@1.0.2", vulnType: "os,library", wantErr: `packages of type "nix" cannot be scanned`},
		{name: "library scanning turned off", purl: "pkg:npm/lodash@4.17.4", vulnType: "os", wantErr: `packages of type "npm" cannot be scanned`},
		{name: "no version", purl: "pkg:npm/lodash", vulnType: "os,library", wantErr: "invalid package URL"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cacheDir, reportsDir := tmpDirs(t)
			ambassador := ext.NewMockAmbassador()
			sbomPath := filepath.Join(cacheDir, "sbom_1.json")
			if tc.report != "" {
				sbomFile, err := os.Create(sbomPath)
				require.NoError(t, err)
				reportPath := filepath.Join(reportsDir, "report.json")
				require.NoError(t, os.WriteFile(reportPath, []byte(tc.report), 0o600))
				ambassador.On("TempFile", cacheDir, "sbom_*.json").Return(sbomFile, nil)
				ambassador.On("TempFile", reportsDir, mock.Anything).Return(os.Open(reportPath))
				ambassador.On("Environ").Return([]string{})
				ambassador.On("LookPath", "trivy").Return("/usr/local/bin/trivy", nil)
				ambassador.On("RunCmd", mock.Anything).Return([]byte{}, []byte(tc.stderr), nil).Run(func(args mock.Arguments) {
					cmd := args.Get(0).(*exec.Cmd)
					require.Equal(t, "sbom", cmd.Args[1])
					require.Equal(t, sbomPath, cmd.Args[len(cmd.Args)-1])
					for _, env := range cmd.Env {
						require.NotContains(t, env, "TRIVY_PASSWORD")
					}
					body, err := os.ReadFile(sbomPath)
					require.NoError(t, err)
					var sbom cycloneDX
					require.NoError(t, json.Unmarshal(body, &sbom))
					require.Equal(t, []cycloneDXComponent{{Type: "library", Name: "lodash", PURL: tc.purl}}, sbom.Components)
				})
			}

			// RemoteImage is not mocked: a package scan must not contact the registry.
			report, err := NewWrapper(etc.Trivy{CacheDir: cacheDir, ReportsDir: reportsDir, VulnType: tc.vulnType, UseSBOMAccessory: true, Scanners: "vuln"},
				ambassador, testRoot(t)).Scan(context.Background(), ImageRef{
				Name:       "registry.local/library/lodash@sha256:abc",
				Auth:       BasicAuth{Username: "user", Password: "password"},
				PackageURL: tc.purl,
			}, ScanOption{Format: FormatJSON})

			if tc.wantErr == "" {
				require.NoError(t, err)
				require.Len(t, report.Vulnerabilities, 1)
				require.Equal(t, "CVE-2019-10744", report.Vulnerabilities[0].VulnerabilityID)
			} else {
				var scanErr *ScanError
				require.True(t, errors.As(err, &scanErr))
				require.Equal(t, ErrCategoryUnsupportedArtifact, scanErr.Category)
				require.False(t, scanErr.Retryable)
				require.Contains(t, scanErr.Detail, tc.wantErr)
			}
			require.NoFileExists(t, sbomPath)
			ambassador.AssertExpectations(t)
		})
	}
}
