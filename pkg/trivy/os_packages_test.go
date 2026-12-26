package trivy

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/fake"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/container-registry/harbor-scanner-trivy/pkg/etc"
	"github.com/container-registry/harbor-scanner-trivy/pkg/ext"
)

const osPackagesImage = "registry.example/library/app@sha256:5216338b40a7b96416b8b9858974bbe4acc3096ee60acbc4dfb1ee02aecceb10"

// trivyDiagnostics must not show up in a warning or an error.
const trivyDiagnostics = "WARN\tUnsupported os\tGET https://robot:s3cret@registry.example/v2/ /home/scanner/.cache"

// scanWithReport scans an image for which Trivy writes this file from
// testdata/os_packages, and returns the report and the log at the default level.
// The files are Trivy 0.77.0 output for public images, cut down.
func scanWithReport(t *testing.T, config etc.Trivy, format Format, file string) (Report, string, error) {
	t.Helper()
	var logged bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logged, &slog.HandlerOptions{Level: slog.LevelInfo})))
	t.Cleanup(func() { slog.SetDefault(previous) })

	content, err := os.ReadFile(filepath.Join("testdata", "os_packages", file))
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "report.json")
	require.NoError(t, os.WriteFile(path, content, 0o600))
	reportFile, err := os.Open(path)
	require.NoError(t, err)

	img := &fake.FakeImage{}
	img.ManifestReturns(&v1.Manifest{}, nil)
	ambassador := ext.NewMockAmbassador()
	ambassador.On("Environ").Return([]string{})
	ambassador.On("LookPath", "trivy").Return("/usr/local/bin/trivy", nil)
	ambassador.On("RemoteImage", mock.Anything, mock.Anything).Return(img, nil)
	ambassador.On("TempFile", mock.Anything, mock.Anything).Return(reportFile, nil)
	ambassador.On("RunCmd", mock.Anything).Return([]byte{}, []byte(trivyDiagnostics), nil)

	report, err := NewWrapper(config, ambassador, testRoot(t)).Scan(context.Background(),
		ImageRef{Name: osPackagesImage, Auth: BasicAuth{Username: "robot", Password: "s3cret"}},
		ScanOption{Format: format})
	return report, logged.String(), err
}

// warnings returns the WARN records of a JSON log.
func warnings(t *testing.T, log string) []map[string]any {
	t.Helper()
	var found []map[string]any
	for _, line := range bytes.Split([]byte(log), []byte("\n")) {
		if len(line) == 0 {
			continue
		}
		var record map[string]any
		require.NoError(t, json.Unmarshal(line, &record))
		if record["level"] == "WARN" {
			found = append(found, record)
		}
	}
	return found
}

func requireNoDiagnostics(t *testing.T, text string) {
	t.Helper()
	for _, private := range []string{"s3cret", "robot", "https://", "/home/scanner", "Unsupported os"} {
		require.NotContains(t, text, private)
	}
}

func TestScanWarnsWhenOSPackagesWereNotChecked(t *testing.T) {
	config := etc.Trivy{VulnType: "os,library", Scanners: "vuln"}
	for _, tc := range []struct {
		file, reason    string
		vulnerabilities int
	}{
		{file: "no_os.json", reason: "no operating system detected"},
		{file: "unsupported_os.json", reason: "unsupported operating system: fedora 43"},
		{file: "unsupported_os_with_language_packages.json", reason: "unsupported operating system: centos-stream 10"},
		{file: "no_os_packages.json", reason: "no OS packages detected: debian 12.15"},
		{file: "supported_os.json", vulnerabilities: 1},
	} {
		t.Run(tc.file, func(t *testing.T) {
			report, log, err := scanWithReport(t, config, FormatJSON, tc.file)
			require.NoError(t, err)
			require.Len(t, report.Vulnerabilities, tc.vulnerabilities)
			requireNoDiagnostics(t, log)

			found := warnings(t, log)
			if tc.reason == "" {
				require.Empty(t, found)
				return
			}
			require.Len(t, found, 1)
			require.Equal(t, "OS packages were not checked for vulnerabilities", found[0]["msg"])
			require.Equal(t, osPackagesImage, found[0]["image_ref"])
			require.Equal(t, tc.reason, found[0]["reason"])
		})
	}
}

func TestScanDoesNotWarnWhenOSPackagesAreNotRequested(t *testing.T) {
	for _, config := range []etc.Trivy{
		{VulnType: "library", Scanners: "vuln"},
		{VulnType: "os,library", Scanners: "secret"},
	} {
		_, log, err := scanWithReport(t, config, FormatJSON, "no_os.json")
		require.NoError(t, err)
		require.Empty(t, warnings(t, log))
	}
}

func TestOSPackagesGap(t *testing.T) {
	debian := &OS{Family: "debian", Name: "12"}
	for _, tc := range []struct {
		name, reason string
		report       ScanReport
	}{
		{"packages without a detected OS", "no operating system detected", ScanReport{Metadata: ScanMetadata{OS: &OS{Family: "none"}}}},
		{"packages without vulnerabilities", "", ScanReport{
			Metadata: ScanMetadata{OS: debian},
			Results:  []ScanResult{{Class: ClassOSPackages, Packages: make([]struct{}, 1)}},
		}},
		{"vulnerabilities without a package list", "", ScanReport{
			Metadata: ScanMetadata{OS: debian},
			Results:  []ScanResult{{Class: ClassOSPackages, Vulnerabilities: []Vulnerability{{}}}},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.reason, tc.report.osPackagesGap())
		})
	}
}

// The reason is shown to users who can read the scan log. It is one of three
// texts and at most the name of the OS, whatever the image says its OS is.
func TestOSPackagesGapUsesFixedReasonsOnly(t *testing.T) {
	for _, tc := range []struct {
		os   OS
		name string
	}{
		{OS{Family: "fedora", Name: "43"}, ": fedora 43"},
		{OS{Family: "opensuse-leap", Name: "15.6"}, ": opensuse-leap 15.6"},
		{OS{Family: "alpine", Name: "3.23.0_alpha20260101"}, ": alpine 3.23.0_alpha20260101"},
		{OS{Family: "amazon", Name: "2 (Karoo)"}, ": amazon 2"},
		{OS{Family: "fedora"}, ": fedora"},
		{OS{Family: "fedora", Name: "https://robot:s3cret@registry.example"}, ": fedora"},
		{OS{Family: "fedora", Name: "/home/scanner/.cache"}, ": fedora"},
		{OS{Family: "fedora", Name: "43\nFATAL"}, ": fedora"},
		{OS{Family: "fedora", Name: strings.Repeat("4", 33)}, ": fedora"},
		{OS{Family: "https://registry.example", Name: "43"}, ""},
	} {
		t.Run(tc.os.Family+" "+tc.os.Name, func(t *testing.T) {
			report := ScanReport{Metadata: ScanMetadata{OS: &tc.os}}
			require.Equal(t, "unsupported operating system"+tc.name, report.osPackagesGap())
			report.Results = []ScanResult{{Class: ClassOSPackages}}
			require.Equal(t, "no OS packages detected"+tc.name, report.osPackagesGap())
		})
	}
}

// Without the package list, a supported image with no findings would look like
// an image without OS packages.
func TestPackageListIsRequestedWhenOSPackagesAreScanned(t *testing.T) {
	for _, tc := range []struct {
		name   string
		config etc.Trivy
		kind   Target
		format Format
		want   bool
	}{
		{"image", etc.Trivy{VulnType: "os,library", Scanners: "vuln"}, TargetImage, FormatJSON, true},
		{"SBOM accessory", etc.Trivy{VulnType: "os,library", Scanners: "vuln"}, TargetSBOM, FormatJSON, true},
		{"language packages only", etc.Trivy{VulnType: "library", Scanners: "vuln"}, TargetImage, FormatJSON, false},
		{"SBOM generation", etc.Trivy{VulnType: "os,library", Scanners: "vuln"}, TargetImage, FormatSPDX, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ambassador := ext.NewMockAmbassador()
			ambassador.On("Environ").Return([]string{"TRIVY_LIST_ALL_PKGS=false"})
			ambassador.On("LookPath", "trivy").Return("/usr/local/bin/trivy", nil)
			w := &wrapper{config: tc.config, ambassador: ambassador}
			target := ScanTarget{kind: tc.kind, filePath: "sbom.json", ref: ImageRef{Name: osPackagesImage, Auth: NoAuth{}}}
			cmd, err := w.prepareScanCmd(context.Background(), target, "report.json", ScanOption{Format: tc.format}, t.TempDir())
			require.NoError(t, err)
			require.Equal(t, tc.want, slices.Contains(cmd.Args, "--list-all-pkgs"))
		})
	}
}
