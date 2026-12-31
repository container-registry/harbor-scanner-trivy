package trivy

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/container-registry/harbor-scanner-trivy/pkg/etc"
	"github.com/container-registry/harbor-scanner-trivy/pkg/ext"
	"github.com/container-registry/harbor-scanner-trivy/pkg/http/api"
	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"golang.org/x/xerrors"
)

// maxNativePackageSize bounds the raw package archive copied out of the
// registry, so a malformed manifest cannot fill the pod's temp filesystem.
const maxNativePackageSize int64 = 2 << 30

type nativePackageSpec struct {
	label          string
	layerMediaType api.MediaType
	extension      string
}

var nativePackageSpecs = map[string]nativePackageSpec{
	api.MimeTypeHarborRPMPackageV1.String(): {
		label:          "RPM",
		layerMediaType: api.MediaTypeRPM,
		extension:      ".rpm",
	},
	api.MimeTypeHarborAPKPackageV1.String(): {
		label:          "APK",
		layerMediaType: api.MediaTypeAPK,
		extension:      ".apk",
	},
}

func nativePackageSpecFor(mimeType string) (nativePackageSpec, bool) {
	spec, ok := nativePackageSpecs[mimeType]
	return spec, ok
}

func isNativePackage(mimeType string) bool {
	_, ok := nativePackageSpecFor(mimeType)
	return ok
}

func isNativeRPMPackage(mimeType string) bool {
	return mimeType == api.MimeTypeHarborRPMPackageV1.String()
}

func newNativePackageTarget(
	ctx context.Context,
	imageRef ImageRef,
	mimeType string,
	config etc.Trivy,
	ambassador ext.Ambassador,
	tempRoot *TempRoot,
) (ScanTarget, error) {
	spec, ok := nativePackageSpecFor(mimeType)
	if !ok {
		return ScanTarget{}, xerrors.Errorf("unsupported native artifact mime type %q", mimeType)
	}
	if tempRoot == nil {
		return ScanTarget{}, xerrors.New("missing adapter temp root")
	}

	var nameOpts []name.Option
	if imageRef.NonSSL {
		nameOpts = append(nameOpts, name.Insecure)
	}
	ref, err := name.ParseReference(imageRef.Name, nameOpts...)
	if err != nil {
		return ScanTarget{}, &ScanError{
			Category: ErrCategoryImageFetch,
			ImageRef: imageRef.Name,
			Detail:   "parsing artifact reference",
			Cause:    err,
		}
	}

	authOpt := remote.WithAuthFromKeychain(authn.DefaultKeychain)
	switch a := imageRef.Auth.(type) {
	case NoAuth:
	case BasicAuth:
		authOpt = remote.WithAuth(&authn.Basic{
			Username: a.Username,
			Password: a.Password,
		})
	case BearerAuth:
		authOpt = remote.WithAuth(&authn.Bearer{
			Token: a.Token,
		})
	default:
		return ScanTarget{}, xerrors.Errorf("invalid auth type %T", a)
	}

	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: config.Insecure}
	trOpt := remote.WithTransport(tr)
	ctxOpt := remote.WithContext(ctx)

	img, err := ambassador.RemoteImage(ref, authOpt, trOpt, ctxOpt)
	if err != nil {
		category := classifyRemoteError(err)
		return ScanTarget{}, &ScanError{
			Category:  category,
			Retryable: retryable(category),
			ImageRef:  imageRef.Name,
			Detail:    "fetching native artifact manifest",
			Cause:     err,
		}
	}

	m, err := img.Manifest()
	if err != nil {
		category := classifyRemoteError(err)
		if category == ErrCategoryImageFetch {
			category = ErrCategoryManifest
		}
		return ScanTarget{}, &ScanError{
			Category:  category,
			Retryable: retryable(category),
			ImageRef:  imageRef.Name,
			Detail:    "getting native artifact manifest",
			Cause:     err,
		}
	}

	slog.Debug("Native artifact manifest retrieved",
		slog.String("image_ref", imageRef.Name),
		slog.String("media_type", string(m.MediaType)),
		slog.String("artifact_type", m.ArtifactType),
		slog.Int("layer_count", len(m.Layers)),
	)

	if m.ArtifactType != mimeType {
		return ScanTarget{}, &ScanError{
			Category: ErrCategoryUnsupportedArtifact,
			ImageRef: imageRef.Name,
			Detail: fmt.Sprintf("manifest artifactType %q does not match requested mime type %q",
				m.ArtifactType, mimeType),
		}
	}
	if len(m.Layers) != 1 {
		return ScanTarget{}, &ScanError{
			Category: ErrCategoryUnsupportedArtifact,
			ImageRef: imageRef.Name,
			Detail:   fmt.Sprintf("native %s manifest must contain exactly one layer, got %d", spec.label, len(m.Layers)),
		}
	}

	layerDesc := m.Layers[0]
	if string(layerDesc.MediaType) != string(spec.layerMediaType) {
		return ScanTarget{}, &ScanError{
			Category: ErrCategoryUnsupportedArtifact,
			ImageRef: imageRef.Name,
			Detail: fmt.Sprintf("native %s layer media type %q, expected %q",
				spec.label, layerDesc.MediaType, spec.layerMediaType),
		}
	}
	if _, err := v1.NewHash(layerDesc.Digest.String()); err != nil {
		return ScanTarget{}, &ScanError{
			Category: ErrCategoryUnsupportedArtifact,
			ImageRef: imageRef.Name,
			Detail:   fmt.Sprintf("invalid native %s layer digest %q", spec.label, layerDesc.Digest.String()),
			Cause:    err,
		}
	}
	if layerDesc.Size <= 0 {
		return ScanTarget{}, &ScanError{
			Category: ErrCategoryUnsupportedArtifact,
			ImageRef: imageRef.Name,
			Detail:   fmt.Sprintf("invalid native %s layer size %d", spec.label, layerDesc.Size),
		}
	}
	if layerDesc.Size > maxNativePackageSize {
		return ScanTarget{}, &ScanError{
			Category: ErrCategoryUnsupportedArtifact,
			ImageRef: imageRef.Name,
			Detail:   fmt.Sprintf("native %s layer size %d exceeds limit %d", spec.label, layerDesc.Size, maxNativePackageSize),
		}
	}

	layers, err := img.Layers()
	if err != nil {
		return ScanTarget{}, &ScanError{
			Category:  ErrCategoryManifest,
			Retryable: retryable(ErrCategoryManifest),
			ImageRef:  imageRef.Name,
			Detail:    fmt.Sprintf("getting native %s layer", spec.label),
			Cause:     err,
		}
	}
	if len(layers) != 1 {
		return ScanTarget{}, &ScanError{
			Category: ErrCategoryUnsupportedArtifact,
			ImageRef: imageRef.Name,
			Detail:   fmt.Sprintf("native %s manifest must contain exactly one layer, got %d", spec.label, len(layers)),
		}
	}

	if err := os.MkdirAll(tempRoot.Path(), 0o700); err != nil {
		return ScanTarget{}, xerrors.Errorf("creating adapter temp root: %w", err)
	}
	dir, err := os.MkdirTemp(tempRoot.Path(), "native-"+strings.ToLower(spec.label)+"-")
	if err != nil {
		return ScanTarget{}, xerrors.Errorf("creating native %s temp directory: %w", spec.label, err)
	}
	keepDir := false
	defer func() {
		if !keepDir {
			_ = os.RemoveAll(dir)
		}
	}()

	path := filepath.Join(dir, "package"+spec.extension)
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return ScanTarget{}, xerrors.Errorf("creating native %s temp file: %w", spec.label, err)
	}
	closed := false
	defer func() {
		if !closed {
			_ = file.Close()
		}
	}()

	reader, err := layers[0].Compressed()
	if err != nil {
		category := classifyRemoteError(err)
		return ScanTarget{}, &ScanError{
			Category:  category,
			Retryable: retryable(category),
			ImageRef:  imageRef.Name,
			Detail:    fmt.Sprintf("downloading native %s layer", spec.label),
			Cause:     err,
		}
	}
	hasher := sha256.New()
	written, copyErr := io.Copy(io.MultiWriter(file, hasher), io.LimitReader(reader, layerDesc.Size+1))
	closeReadErr := reader.Close()
	if copyErr != nil {
		category := classifyRemoteError(copyErr)
		return ScanTarget{}, &ScanError{
			Category:  category,
			Retryable: retryable(category),
			ImageRef:  imageRef.Name,
			Detail:    fmt.Sprintf("downloading native %s layer", spec.label),
			Cause:     copyErr,
		}
	}
	if closeReadErr != nil {
		return ScanTarget{}, &ScanError{
			Category: ErrCategoryImageFetch,
			ImageRef: imageRef.Name,
			Detail:   fmt.Sprintf("downloading native %s layer", spec.label),
			Cause:    closeReadErr,
		}
	}
	if written != layerDesc.Size {
		return ScanTarget{}, &ScanError{
			Category: ErrCategoryUnscannable,
			ImageRef: imageRef.Name,
			Detail:   fmt.Sprintf("native %s layer size mismatch: got %d bytes, expected %d", spec.label, written, layerDesc.Size),
		}
	}
	actualDigest := "sha256:" + hex.EncodeToString(hasher.Sum(nil))
	if actualDigest != layerDesc.Digest.String() {
		return ScanTarget{}, &ScanError{
			Category: ErrCategoryUnscannable,
			ImageRef: imageRef.Name,
			Detail:   fmt.Sprintf("native %s layer digest mismatch: got %s, expected %s", spec.label, actualDigest, layerDesc.Digest.String()),
		}
	}
	if err := file.Close(); err != nil {
		closed = true
		return ScanTarget{}, xerrors.Errorf("closing native %s temp file: %w", spec.label, err)
	}
	closed = true

	targetPath := path
	if mimeType == api.MimeTypeHarborAPKPackageV1.String() {
		rootfs := filepath.Join(dir, "rootfs")
		if err := buildAPKRootfs(path, rootfs); err != nil {
			return ScanTarget{}, &ScanError{
				Category: ErrCategoryUnscannable,
				ImageRef: imageRef.Name,
				Detail:   fmt.Sprintf("reading APK package metadata: %v", err),
				Cause:    err,
			}
		}
		// Trivy reads the private installed database, not the raw archive.
		_ = os.Remove(path)
		targetPath = rootfs
	}
	keepDir = true

	return ScanTarget{
		img:            img,
		ref:            imageRef,
		kind:           TargetFilesystem,
		filePath:       targetPath,
		cleanupDir:     dir,
		nativeMIMEType: mimeType,
	}, nil
}

func validateNativePackageInventory(mimeType string, format Format, doc any) error {
	switch mimeType {
	case api.MimeTypeHarborRPMPackageV1.String():
		return validateNativeRPMPackageInventory(format, doc)
	case api.MimeTypeHarborAPKPackageV1.String():
		return validateNativeAPKPackageInventory(format, doc)
	default:
		return fmt.Errorf("unsupported native artifact mime type %q", mimeType)
	}
}

func validateNativeRPMPackageInventory(format Format, doc any) error {
	root, ok := doc.(map[string]any)
	if !ok {
		return xerrors.New("standalone RPM SBOM is not a JSON object")
	}
	switch format {
	case FormatSPDX:
		packages, _ := root["packages"].([]any)
		for _, item := range packages {
			pkg, ok := item.(map[string]any)
			if !ok {
				continue
			}
			refs, _ := pkg["externalRefs"].([]any)
			for _, ref := range refs {
				entry, ok := ref.(map[string]any)
				if !ok {
					continue
				}
				refType, _ := entry["referenceType"].(string)
				locator, _ := entry["referenceLocator"].(string)
				if strings.EqualFold(refType, "purl") && strings.HasPrefix(locator, "pkg:rpm/") {
					return nil
				}
			}
		}
	case FormatCycloneDX:
		components, _ := root["components"].([]any)
		for _, item := range components {
			component, ok := item.(map[string]any)
			if !ok {
				continue
			}
			purl, _ := component["purl"].(string)
			if strings.HasPrefix(purl, "pkg:rpm/") {
				return nil
			}
		}
	default:
		return fmt.Errorf("unsupported SBOM format %s for standalone RPM artifact", format)
	}
	return xerrors.New("standalone RPM SBOM contains zero RPM package inventory")
}

func validateNativeAPKPackageInventory(format Format, doc any) error {
	root, ok := doc.(map[string]any)
	if !ok {
		return xerrors.New("standalone APK SBOM is not a JSON object")
	}
	switch format {
	case FormatSPDX:
		packages, _ := root["packages"].([]any)
		for _, item := range packages {
			pkg, ok := item.(map[string]any)
			if !ok {
				continue
			}
			name, _ := pkg["name"].(string)
			version, _ := pkg["versionInfo"].(string)
			if strings.TrimSpace(name) == "" || strings.TrimSpace(version) == "" {
				continue
			}
			if spdxPackageIsAPK(pkg) {
				return nil
			}
		}
	case FormatCycloneDX:
		components, _ := root["components"].([]any)
		for _, item := range components {
			component, ok := item.(map[string]any)
			if !ok {
				continue
			}
			name, _ := component["name"].(string)
			version, _ := component["version"].(string)
			if strings.TrimSpace(name) == "" || strings.TrimSpace(version) == "" {
				continue
			}
			if componentType, _ := component["type"].(string); componentType == "operating-system" {
				continue
			}
			if cycloneDXComponentIsAPK(component) {
				return nil
			}
		}
	default:
		return fmt.Errorf("unsupported SBOM format %s for standalone APK artifact", format)
	}
	return xerrors.New("standalone APK SBOM contains zero APK package inventory")
}

func spdxPackageIsAPK(pkg map[string]any) bool {
	hasOtherPurl := false
	refs, _ := pkg["externalRefs"].([]any)
	for _, ref := range refs {
		entry, ok := ref.(map[string]any)
		if !ok {
			continue
		}
		if !strings.EqualFold(stringValue(entry["referenceType"]), "purl") {
			continue
		}
		locator := stringValue(entry["referenceLocator"])
		if strings.HasPrefix(locator, "pkg:apk/") {
			return true
		}
		if strings.HasPrefix(locator, "pkg:") {
			hasOtherPurl = true
		}
	}
	if hasOtherPurl {
		return false
	}
	// Without an os-release, Trivy inventories the APK database without a
	// distro-qualified purl. PkgID is its package marker in that output.
	annotations, _ := pkg["annotations"].([]any)
	for _, annotation := range annotations {
		entry, ok := annotation.(map[string]any)
		if ok && strings.HasPrefix(stringValue(entry["comment"]), "PkgID: ") {
			return true
		}
	}
	return false
}

func cycloneDXComponentIsAPK(component map[string]any) bool {
	if purl := stringValue(component["purl"]); purl != "" {
		return strings.HasPrefix(purl, "pkg:apk/")
	}
	properties, _ := component["properties"].([]any)
	for _, property := range properties {
		entry, ok := property.(map[string]any)
		if !ok {
			continue
		}
		if stringValue(entry["name"]) == "aquasecurity:trivy:PkgID" && strings.TrimSpace(stringValue(entry["value"])) != "" {
			return true
		}
	}
	return false
}

func stringValue(value any) string {
	s, _ := value.(string)
	return s
}
