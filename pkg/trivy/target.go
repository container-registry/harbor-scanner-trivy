package trivy

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/container-registry/harbor-scanner-trivy/pkg/etc"
	"github.com/container-registry/harbor-scanner-trivy/pkg/ext"
	"github.com/container-registry/harbor-scanner-trivy/pkg/metrics"
	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/remote/transport"
	"golang.org/x/xerrors"
)

type Target string

const (
	TargetSBOM       Target = "sbom"
	TargetImage      Target = "image"
	TargetFilesystem Target = "fs"

	// HarborSBOMArtifactType identifies Harbor-generated SBOM accessory
	// artifacts. Harbor sets it as the accessory manifest's config media type
	// and reports it as the artifactType in OCI referrers responses.
	HarborSBOMArtifactType = "application/vnd.goharbor.harbor.sbom.v1"

	annotationCreated = "created"
)

// scannableLayerMediaTypes is the set of layer media types that Trivy can process.
// Layers with media types not in this set are non-archive payloads (signatures,
// attestations, DSSE envelopes) that Trivy will fail to extract as tar archives.
var scannableLayerMediaTypes = map[string]struct{}{
	// Docker/OCI image layers (actual content Trivy scans)
	"application/vnd.docker.image.rootfs.diff.tar.gzip":              {},
	"application/vnd.docker.image.rootfs.diff.tar":                   {},
	"application/vnd.oci.image.layer.v1.tar":                         {},
	"application/vnd.oci.image.layer.v1.tar+gzip":                    {},
	"application/vnd.oci.image.layer.v1.tar+zstd":                    {},
	"application/vnd.oci.image.layer.nondistributable.v1.tar":        {},
	"application/vnd.oci.image.layer.nondistributable.v1.tar+gzip":   {},
	"application/vnd.oci.image.layer.nondistributable.v1.tar+zstd":   {},
	"application/vnd.docker.image.rootfs.foreign.diff.tar.gzip":      {},
	"application/vnd.oci.image.layer.nondistributable.v1.tar+gzip;q": {},
	// Empty/no layers is OK (scratch images)
}

type ScanTarget struct {
	img            v1.Image
	ref            ImageRef
	kind           Target
	filePath       string // For SBOM and native package archives
	cleanupDir     string // Private directory owned by a native package target
	nativeMIMEType string
	fromAccessory  bool // SBOM discovered via referrers, not sent by Harbor
}

func newTarget(ctx context.Context, imageRef ImageRef, config etc.Trivy, ambassador ext.Ambassador, useSBOMAccessory bool, recorders ...*metrics.Recorder) (ScanTarget, error) {
	recorder := metrics.Optional(recorders)
	var nameOpts []name.Option
	slog.Debug("newTarget",
		slog.Bool("nonssl", imageRef.NonSSL),
		slog.Bool("insecure", config.Insecure),
	)
	if imageRef.NonSSL {
		nameOpts = append(nameOpts, name.Insecure)
	}
	ref, err := name.ParseReference(imageRef.Name, nameOpts...)
	if err != nil {
		return ScanTarget{}, &ScanError{
			Category: ErrCategoryImageFetch,
			ImageRef: imageRef.Name,
			Detail:   "parsing image reference",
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
			Detail:    "fetching image from registry",
			Cause:     err,
		}
	}

	target := ScanTarget{
		img: img,
		ref: imageRef,
	}

	m, err := target.img.Manifest()
	if err != nil {
		// Report what actually failed, not just where. A manifest read refused
		// for credentials is terminal, and calling that "manifest" hid both the
		// cause and the reason it was not retried.
		category := classifyRemoteError(err)
		if category == ErrCategoryImageFetch {
			category = ErrCategoryManifest
		}
		return ScanTarget{}, &ScanError{
			Category:  category,
			Retryable: retryable(category),
			ImageRef:  imageRef.Name,
			Detail:    "getting image manifest",
			Cause:     err,
		}
	}

	slog.Debug("Image manifest retrieved",
		slog.String("image_ref", imageRef.Name),
		slog.String("media_type", string(m.MediaType)),
		slog.String("artifact_type", m.ArtifactType),
		slog.String("config_media_type", string(m.Config.MediaType)),
		slog.Int("layer_count", len(m.Layers)),
	)

	for i, l := range m.Layers {
		slog.Debug("Layer info",
			slog.String("image_ref", imageRef.Name),
			slog.Int("index", i),
			slog.String("media_type", string(l.MediaType)),
			slog.Int64("size", l.Size),
			slog.String("digest", l.Digest.String()),
		)
	}

	switch m.ArtifactType {
	case HarborSBOMArtifactType:
		target.kind = TargetSBOM
		if target.filePath, err = downloadSBOM(img, config.CacheDir, ambassador); err != nil {
			return ScanTarget{}, xerrors.Errorf("downloading SBOM: %w", err)
		}
	default:
		if useSBOMAccessory {
			if sbomImg, ok := findSBOMAccessoryObserved(ref, img, ambassador, recorder, authOpt, trOpt, ctxOpt); ok {
				filePath, err := downloadSBOM(sbomImg, config.CacheDir, ambassador)
				if err == nil {
					target.kind = TargetSBOM
					target.filePath = filePath
					target.fromAccessory = true
					return target, nil
				}
				recorder.Inc("sbom_accessory_events_total", "fallback")
				slog.Warn("Downloading SBOM accessory failed, scanning image instead",
					slog.String("image_ref", imageRef.Name),
					slog.String("err", err.Error()),
				)
			}
		}

		target.kind = TargetImage

		// Validate that layers are scannable before invoking Trivy.
		// Non-archive payloads (cosign signatures, DSSE envelopes, in-toto attestations)
		// will cause Trivy to fail with "failed to extract the archive: unexpected EOF".
		if err := validateLayers(imageRef.Name, m.Layers); err != nil {
			return ScanTarget{}, err
		}
	}

	return target, nil
}

// findSBOMAccessory looks up an SBOM accessory attached to the scanned image
// via the OCI referrers API. It returns false when the registry has no
// referrers support, no SBOM accessory exists, or any lookup step fails --
// the caller then proceeds with a regular image scan.
func findSBOMAccessory(ref name.Reference, img v1.Image, ambassador ext.Ambassador, opts ...remote.Option) (v1.Image, bool) {
	return findSBOMAccessoryObserved(ref, img, ambassador, nil, opts...)
}

func findSBOMAccessoryObserved(ref name.Reference, img v1.Image, ambassador ext.Ambassador, recorder *metrics.Recorder, opts ...remote.Option) (v1.Image, bool) {
	digest, err := img.Digest()
	if err != nil {
		slog.Warn("Computing image digest for SBOM accessory lookup failed",
			slog.String("image_ref", ref.String()), slog.String("err", err.Error()))
		recorder.Inc("sbom_accessory_events_total", "lookup_error")
		return nil, false
	}
	subject := ref.Context().Digest(digest.String())

	refOpts := append([]remote.Option{remote.WithFilter("artifactType", HarborSBOMArtifactType)}, opts...)
	idx, err := ambassador.Referrers(subject, refOpts...)
	if err != nil {
		slog.Debug("Referrers lookup for SBOM accessory failed",
			slog.String("image_ref", ref.String()), slog.String("err", err.Error()))
		recorder.Inc("sbom_accessory_events_total", "lookup_error")
		return nil, false
	}

	im, err := idx.IndexManifest()
	if err != nil {
		slog.Warn("Reading referrers index failed",
			slog.String("image_ref", ref.String()), slog.String("err", err.Error()))
		recorder.Inc("sbom_accessory_events_total", "lookup_error")
		return nil, false
	}

	// Registries are not required to apply the artifactType filter, so filter
	// client-side and prefer the most recently created accessory.
	var latest *v1.Descriptor
	var latestCreated time.Time
	for i := range im.Manifests {
		desc := &im.Manifests[i]
		if desc.ArtifactType != HarborSBOMArtifactType {
			continue
		}
		created, _ := time.Parse(time.RFC3339, desc.Annotations[annotationCreated])
		if latest == nil || created.After(latestCreated) {
			latest = desc
			latestCreated = created
		}
	}
	if latest == nil {
		recorder.Inc("sbom_accessory_events_total", "lookup_miss")
		return nil, false
	}

	acc, err := ambassador.RemoteImage(subject.Context().Digest(latest.Digest.String()), opts...)
	if err != nil {
		slog.Warn("Fetching SBOM accessory manifest failed",
			slog.String("image_ref", ref.String()),
			slog.String("accessory_digest", latest.Digest.String()),
			slog.String("err", err.Error()))
		recorder.Inc("sbom_accessory_events_total", "lookup_error")
		return nil, false
	}

	slog.Info("Using SBOM accessory instead of image scan",
		slog.String("image_ref", ref.String()),
		slog.String("accessory_digest", latest.Digest.String()))
	recorder.Inc("sbom_accessory_events_total", "lookup_hit")
	return acc, true
}

// validateLayers checks that all layers in the manifest have media types that
// Trivy can scan (tar archives). Returns a ScanError if any layer has a
// non-scannable media type (e.g., cosign signatures, DSSE envelopes).
func validateLayers(imageRef string, layers []v1.Descriptor) error {
	for _, l := range layers {
		mt := string(l.MediaType)
		if _, ok := scannableLayerMediaTypes[mt]; !ok && mt != "" {
			slog.Warn("Image has unscannable layer",
				slog.String("image_ref", imageRef),
				slog.String("media_type", mt),
				slog.String("digest", l.Digest.String()),
				slog.Int64("size", l.Size),
			)
			return &ScanError{
				Category: ErrCategoryUnscannable,
				ImageRef: imageRef,
				Detail: "artifact contains non-scannable layer with media type " + mt +
					" (expected tar archive); this is likely a signature, attestation, or SBOM artifact, not a container image",
			}
		}
	}
	return nil
}

// classifyRemoteError categorizes errors from go-containerregistry's remote.Image.
func classifyRemoteError(err error) ScanErrorCategory {
	msg := strings.ToLower(err.Error())
	authFailure := isAuthenticationErrorMessage(msg)
	notFound := isArtifactNotFoundMessage(msg)
	var registryError *transport.Error
	if errors.As(err, &registryError) {
		if registryError.StatusCode == http.StatusTooManyRequests {
			return ErrCategoryRateLimit
		}
		authFailure = registryError.StatusCode == http.StatusUnauthorized || registryError.StatusCode == http.StatusForbidden
		// Only a 404 decides notFound: errors.As returns only the first
		// registry error, and a NOT_FOUND joined after an anonymous 401 must
		// still win. A 404 from the /v2/ ping or the token realm means a
		// misconfigured endpoint, not a deleted artifact, and must stay
		// retryable.
		if registryError.StatusCode == http.StatusNotFound {
			notFound = registryError.Request == nil || strings.Contains(registryError.Request.URL.Path, "/manifests/")
		}
	}
	switch {
	case notFound:
		return ErrCategoryArtifactNotFound
	case authFailure:
		return ErrCategoryAuth
	case strings.Contains(msg, "connection refused") || strings.Contains(msg, "no such host") || strings.Contains(msg, "dial tcp"):
		return ErrCategoryNetwork
	case strings.Contains(msg, "timeout") || strings.Contains(msg, "deadline exceeded"):
		return ErrCategoryTimeout
	default:
		return ErrCategoryImageFetch
	}
}

func (t ScanTarget) Name() (string, error) {
	switch t.kind {
	case TargetSBOM, TargetFilesystem:
		return t.filePath, nil
	case TargetImage:
		return t.ref.Name, nil
	default:
		return "", xerrors.Errorf("invalid target type %s", t.kind)
	}
}

func (t ScanTarget) NonSSL() bool {
	return t.ref.NonSSL
}

func (t ScanTarget) Auth() RegistryAuth {
	switch t.kind {
	case TargetSBOM, TargetFilesystem:
		return NoAuth{}
	case TargetImage:
		return t.ref.Auth
	default:
		return NoAuth{}
	}
}

func (t ScanTarget) Clean() error {
	if t.cleanupDir != "" {
		return os.RemoveAll(t.cleanupDir)
	}
	switch t.kind {
	case TargetSBOM, TargetFilesystem:
		if t.filePath == "" {
			return nil
		}
		return os.Remove(t.filePath)
	default:
		return nil
	}
}

// downloadSBOM downloads the SBOM from the registry and returns the path to the downloaded file.
func downloadSBOM(img v1.Image, cacheDir string, ambassador ext.Ambassador) (string, error) {
	layers, err := img.Layers()
	if err != nil {
		return "", xerrors.Errorf("get image layers: %w", err)
	} else if len(layers) != 1 {
		return "", xerrors.Errorf("invalid number of layers: %d", len(layers))
	}

	r, err := layers[0].Uncompressed()
	if err != nil {
		return "", xerrors.Errorf("uncompress layer: %w", err)
	}
	defer r.Close()

	sbomFile, err := ambassador.TempFile(cacheDir, "sbom_*.json")
	if err != nil {
		return "", xerrors.Errorf("create temp file: %w", err)
	}
	defer sbomFile.Close()

	if _, err = io.Copy(sbomFile, r); err != nil {
		// The caller may fall back to an image scan instead of failing the
		// job, so the orphaned temp file would never be cleaned up otherwise.
		_ = os.Remove(sbomFile.Name())
		return "", xerrors.Errorf("copy layer to temp file: %w", err)
	}

	return sbomFile.Name(), nil
}
