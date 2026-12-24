package trivy

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"slices"
	"strings"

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

// newPackageTarget describes the package in a one-component SBOM. The registry
// is not contacted: the package URL is all Trivy needs to match advisories.
func newPackageTarget(imageRef ImageRef, config etc.Trivy, ambassador ext.Ambassador) (ScanTarget, error) {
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

	if err = json.NewEncoder(file).Encode(cycloneDX{
		BOMFormat:   "CycloneDX",
		SpecVersion: "1.6",
		Version:     1,
		Components:  []cycloneDXComponent{{Type: "library", Name: name, PURL: imageRef.PackageURL}},
	}); err != nil {
		_ = os.Remove(file.Name())
		return ScanTarget{}, xerrors.Errorf("write package SBOM: %w", err)
	}

	slog.Debug("Scanning package by its package URL",
		slog.String("image_ref", imageRef.Name), slog.String("purl", imageRef.PackageURL))
	return ScanTarget{ref: imageRef, kind: TargetSBOM, filePath: file.Name()}, nil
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

func unsupportedPackage(imageRef ImageRef, detail string) *ScanError {
	return &ScanError{
		Category: ErrCategoryUnsupportedArtifact,
		ImageRef: imageRef.Name,
		Detail:   detail,
	}
}
