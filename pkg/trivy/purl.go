package trivy

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"slices"
	"strings"

	"github.com/samber/lo"
	"golang.org/x/xerrors"

	"github.com/container-registry/harbor-scanner-trivy/pkg/etc"
	"github.com/container-registry/harbor-scanner-trivy/pkg/ext"
)

// packageURLTypes are the package URL types Trivy has advisories for. Trivy
// exits 0 with an empty report for any other type, which reads as a clean scan.
var packageURLTypes = []string{
	"cargo",
	"cocoapods",
	"composer",
	"conan",
	"gem",
	"golang",
	"hex",
	"maven",
	"npm",
	"nuget",
	"pub",
	"pypi",
	"swift",
}

// PackageURLTypes returns the package URL types this configuration can scan.
// Language packages are matched only when the library vulnerability type is on.
func PackageURLTypes(config etc.Trivy) []string {
	for _, t := range strings.Split(config.VulnType, ",") {
		if strings.TrimSpace(t) == "library" {
			return slices.Clone(packageURLTypes)
		}
	}
	return nil
}

type cycloneDX struct {
	BOMFormat   string               `json:"bomFormat"`
	SpecVersion string               `json:"specVersion"`
	Version     int                  `json:"version"`
	Components  []cycloneDXComponent `json:"components"`
}

type cycloneDXComponent struct {
	Type string `json:"type"`
	Name string `json:"name"`
	PURL string `json:"purl"`
}

// newPackageTarget describes the package in an SBOM. The registry is not
// contacted: the package URL is all Trivy needs to match advisories.
func newPackageTarget(imageRef ImageRef, config etc.Trivy, ambassador ext.Ambassador, format Format) (ScanTarget, error) {
	purlType, name, err := parsePackageURL(imageRef.PackageURL)
	if err != nil {
		return ScanTarget{}, unsupportedPackage(imageRef, err.Error())
	}
	if !slices.Contains(PackageURLTypes(config), purlType) {
		return ScanTarget{}, unsupportedPackage(imageRef, fmt.Sprintf("packages of type %q cannot be scanned for vulnerabilities", purlType))
	}

	file, err := ambassador.TempFile(config.CacheDir, "sbom_*.json")
	if err != nil {
		return ScanTarget{}, xerrors.Errorf("create temp file: %w", err)
	}
	defer file.Close()

	names := []string{name}
	if purlType == "pypi" && format == FormatJSON { // a generated SBOM must list the package once
		names = pypiSpellings(name)
	}
	components := make([]cycloneDXComponent, 0, len(names))
	for _, n := range names {
		components = append(components, cycloneDXComponent{Type: "library", Name: n, PURL: imageRef.PackageURL})
	}

	if err = json.NewEncoder(file).Encode(cycloneDX{
		BOMFormat:   "CycloneDX",
		SpecVersion: "1.6",
		Version:     1,
		Components:  components,
	}); err != nil {
		_ = os.Remove(file.Name())
		return ScanTarget{}, xerrors.Errorf("write package SBOM: %w", err)
	}

	slog.Debug("Scanning package by its package URL",
		slog.String("image_ref", imageRef.Name), slog.String("purl", imageRef.PackageURL))
	return ScanTarget{ref: imageRef, kind: TargetSBOM, filePath: file.Name()}, nil
}

// pypiSpellings returns the spellings of a PyPI name that Trivy tells apart.
// PyPI treats "-", "_" and "." as the same character, but Trivy keeps the dot of
// an advisory such as products.pluggableauthservice and misses the dashed name.
// A name with too many separators gets its own spelling, all dashes and all dots.
func pypiSpellings(name string) []string {
	const maxSeparators = 6 // 64 spellings

	name = strings.ReplaceAll(strings.ToLower(name), "_", "-") // as Trivy does
	parts := strings.FieldsFunc(name, func(r rune) bool { return strings.ContainsRune("-.", r) })
	if len(parts) == 0 {
		return []string{name}
	}
	if len(parts)-1 > maxSeparators {
		return lo.Uniq([]string{name, strings.Join(parts, "-"), strings.Join(parts, ".")})
	}
	names := parts[:1:1]
	for _, part := range parts[1:] {
		longer := make([]string, 0, 2*len(names))
		for _, n := range names {
			longer = append(longer, n+"-"+part, n+"."+part)
		}
		names = longer
	}
	return names
}

// parsePackageURL returns the type and the full name, namespace included, of
// pkg:type/namespace/name@version. Trivy matches on this name, not on the URL,
// and a package without a version would match nothing.
func parsePackageURL(purl string) (purlType, name string, err error) {
	rest, ok := strings.CutPrefix(purl, "pkg:")
	if !ok {
		return "", "", xerrors.Errorf("invalid package URL %q: missing pkg scheme", purl)
	}
	rest, _, _ = strings.Cut(rest, "#")
	rest, _, _ = strings.Cut(rest, "?")
	purlType, path, _ := strings.Cut(strings.TrimLeft(rest, "/"), "/")
	at := strings.LastIndex(path, "@")
	if purlType == "" || at <= 0 || at == len(path)-1 {
		return "", "", xerrors.Errorf("invalid package URL %q: type, name and version are required", purl)
	}
	if name, err = url.PathUnescape(strings.Trim(path[:at], "/")); err != nil {
		return "", "", xerrors.Errorf("invalid package URL %q: %w", purl, err)
	}
	if name == "" {
		return "", "", xerrors.Errorf("invalid package URL %q: type, name and version are required", purl)
	}
	return strings.ToLower(purlType), name, nil
}

// versionNotCompared reports whether Trivy skipped advisories because it could not
// parse the package's version. Trivy only warns and exits 0 without findings. A
// bad range in an advisory is logged as "constraint error" and does not count.
func versionNotCompared(diagnostics string) bool {
	return strings.Contains(diagnostics, "version error (")
}

func unsupportedPackage(imageRef ImageRef, detail string) *ScanError {
	return &ScanError{
		Category: ErrCategoryUnsupportedArtifact,
		ImageRef: imageRef.Name,
		Detail:   detail,
	}
}
