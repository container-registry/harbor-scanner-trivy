package trivy

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

const maxAPKControlSize = 8 << 20

var apkField = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._+~-]*$`)

// buildAPKRootfs creates a private rootfs containing a one-record APK
// installed database from .PKGINFO. No os-release is synthesized: .PKGINFO
// does not establish Alpine release provenance or advisory coverage. Trivy
// therefore emits the package with generic PkgID/PkgType=none markers and no
// pkg:apk purl; validation checks those markers rather than invented distro
// metadata.
func buildAPKRootfs(packagePath, root string) error {
	f, err := os.Open(packagePath)
	if err != nil {
		return err
	}
	defer f.Close()
	record, err := apkInstalledRecord(f)
	if err != nil {
		return err
	}
	db := filepath.Join(root, "lib", "apk", "db")
	if err := os.MkdirAll(db, 0o700); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(db, "installed"), record, 0o600)
}

func apkInstalledRecord(r io.Reader) ([]byte, error) {
	source := bufio.NewReader(r)
	for range 2 {
		gz, err := gzip.NewReader(source)
		if err != nil {
			return nil, err
		}
		gz.Multistream(false)
		member, err := io.ReadAll(io.LimitReader(gz, maxAPKControlSize+1))
		closeErr := gz.Close()
		if err != nil {
			return nil, err
		}
		if closeErr != nil {
			return nil, closeErr
		}
		if len(member) > maxAPKControlSize {
			return nil, fmt.Errorf("APK control member exceeds limit")
		}
		archive := tar.NewReader(bytes.NewReader(member))
		for {
			header, err := archive.Next()
			if err == io.EOF {
				break
			}
			if err != nil {
				return nil, err
			}
			if header.Name == ".PKGINFO" && header.Typeflag == tar.TypeReg {
				return parseAPKControl(archive)
			}
		}
	}
	return nil, fmt.Errorf("missing APK control record")
}

func parseAPKControl(r io.Reader) ([]byte, error) {
	fields := map[string]string{}
	lines := bufio.NewScanner(r)
	for lines.Scan() {
		key, value, ok := strings.Cut(lines.Text(), " = ")
		if !ok {
			continue
		}
		switch key {
		case "pkgname", "pkgver", "arch", "origin":
			if !apkField.MatchString(value) || fields[key] != "" {
				return nil, fmt.Errorf("invalid APK field %q", key)
			}
			fields[key] = value
		}
	}
	if err := lines.Err(); err != nil {
		return nil, err
	}
	if fields["pkgname"] == "" || fields["pkgver"] == "" || fields["arch"] == "" {
		return nil, fmt.Errorf("missing APK name, version or architecture")
	}
	var record strings.Builder
	fmt.Fprintf(&record, "P:%s\nV:%s\nA:%s\n", fields["pkgname"], fields["pkgver"], fields["arch"])
	if origin := fields["origin"]; origin != "" {
		fmt.Fprintf(&record, "o:%s\n", origin)
	}
	record.WriteByte('\n')
	return []byte(record.String()), nil
}
