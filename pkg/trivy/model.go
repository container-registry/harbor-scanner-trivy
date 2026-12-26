package trivy

import (
	"regexp"
	"strings"
	"time"
)

const SchemaVersion = 2

type ScanReport struct {
	SchemaVersion int
	Metadata      ScanMetadata `json:"Metadata"`
	Results       []ScanResult `json:"Results"`
}

type ScanMetadata struct {
	// OS is nil when Trivy detected no operating system.
	OS *OS `json:"OS"`
}

type OS struct {
	Family string `json:"Family"`
	Name   string `json:"Name"`
}

// ClassOSPackages is the class of the result that holds the OS packages.
const ClassOSPackages = "os-pkgs"

type ScanResult struct {
	Target          string          `json:"Target"`
	Class           string          `json:"Class"`
	Packages        []struct{}      `json:"Packages"` // only counted
	Vulnerabilities []Vulnerability `json:"Vulnerabilities"`
}

// Reasons why a report covers no OS packages. They reach the adapter log and the
// scan error, so nothing but the name of the OS is ever added to them.
const (
	gapNoOS          = "no operating system detected"
	gapNoPackages    = "no OS packages detected"
	gapUnsupportedOS = "unsupported operating system"
)

// osNamePart matches the OS families and versions that may be shown. Both come
// from the scanned image, which can hold any text.
var osNamePart = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,31}$`)

// String returns the family and version. It leaves out a part that does not
// look like one, and is empty without a family.
func (o OS) String() string {
	if !osNamePart.MatchString(o.Family) {
		return ""
	}
	// Some versions carry a code name, as in "2 (Karoo)".
	version, _, _ := strings.Cut(o.Name, " ")
	if !osNamePart.MatchString(version) {
		return o.Family
	}
	return o.Family + " " + version
}

// osPackagesGap says why the report covers no OS packages. It is empty when the
// report covers them.
func (r ScanReport) osPackagesGap() string {
	// Trivy names the family "none" when it found packages but no OS.
	if r.Metadata.OS == nil || r.Metadata.OS.Family == "" || r.Metadata.OS.Family == "none" {
		return gapNoOS
	}
	// Trivy leaves the result out when it has no vulnerability data for the OS.
	reason := gapUnsupportedOS
	for _, result := range r.Results {
		if result.Class != ClassOSPackages {
			continue
		}
		if len(result.Packages) > 0 || len(result.Vulnerabilities) > 0 {
			return ""
		}
		reason = gapNoPackages
	}
	if name := r.Metadata.OS.String(); name != "" {
		return reason + ": " + name
	}
	return reason
}

type Metadata struct {
	NextUpdate time.Time `json:"NextUpdate"`
	UpdatedAt  time.Time `json:"UpdatedAt"`
}

type VersionInfo struct {
	Version         string    `json:"Version,omitempty"`
	VulnerabilityDB *Metadata `json:"VulnerabilityDB"`
	JavaDB          *Metadata `json:"JavaDB"`
}

type Layer struct {
	Digest string `json:"Digest"`
	DiffID string `json:"DiffID"`
}

type CVSSInfo struct {
	V2Vector string   `json:"V2Vector,omitempty"`
	V3Vector string   `json:"V3Vector,omitempty"`
	V2Score  *float32 `json:"V2Score,omitempty"`
	V3Score  *float32 `json:"V3Score,omitempty"`
}

type Report struct {
	SBOM            any
	Vulnerabilities []Vulnerability
}

type Vulnerability struct {
	VulnerabilityID  string              `json:"VulnerabilityID"`
	PkgName          string              `json:"PkgName"`
	InstalledVersion string              `json:"InstalledVersion"`
	Status           string              `json:"Status"`
	FixedVersion     string              `json:"FixedVersion"`
	Title            string              `json:"Title"`
	Description      string              `json:"Description"`
	Severity         string              `json:"Severity"`
	References       []string            `json:"References"`
	PrimaryURL       string              `json:"PrimaryURL"`
	Layer            *Layer              `json:"Layer"`
	CVSS             map[string]CVSSInfo `json:"CVSS"`
	CweIDs           []string            `json:"CweIDs"`
}
