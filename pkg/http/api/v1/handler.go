package v1

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/samber/lo"

	"github.com/container-registry/harbor-scanner-trivy/pkg/etc"
	"github.com/container-registry/harbor-scanner-trivy/pkg/harbor"
	"github.com/container-registry/harbor-scanner-trivy/pkg/http/api"
	"github.com/container-registry/harbor-scanner-trivy/pkg/job"
	"github.com/container-registry/harbor-scanner-trivy/pkg/metrics"
	"github.com/container-registry/harbor-scanner-trivy/pkg/persistence"
	"github.com/container-registry/harbor-scanner-trivy/pkg/queue"
	"github.com/container-registry/harbor-scanner-trivy/pkg/trivy"
	"github.com/gorilla/mux"
	"github.com/gorilla/schema"
)

const (
	pathVarScanRequestID = "scan_request_id"

	propertyScannerType        = "harbor.scanner-adapter/scanner-type"
	propertyDBUpdatedAt        = "harbor.scanner-adapter/vulnerability-database-updated-at"
	propertyDBNextUpdateAt     = "harbor.scanner-adapter/vulnerability-database-next-update-at"
	propertyJavaDBUpdatedAt    = "harbor.scanner-adapter/vulnerability-java-database-updated-at"
	propertyJavaDBNextUpdateAt = "harbor.scanner-adapter/vulnerability-java-database-next-update-at"
)

var decoder = schema.NewDecoder()

type requestHandler struct {
	metrics  *metrics.Recorder
	info     etc.BuildInfo
	config   etc.Config
	enqueuer queue.Enqueuer
	store    persistence.Store
	wrapper  trivy.Wrapper
	worker   queue.Worker
	api.BaseHandler
}

func NewAPIHandler(info etc.BuildInfo, config etc.Config, enqueuer queue.Enqueuer, store persistence.Store, wrapper trivy.Wrapper, worker queue.Worker, recorders ...*metrics.Recorder) http.Handler {
	handler := &requestHandler{
		metrics:  metrics.Optional(recorders),
		info:     info,
		config:   config,
		enqueuer: enqueuer,
		store:    store,
		wrapper:  wrapper,
		worker:   worker,
	}

	router := mux.NewRouter()
	router.Use(handler.logRequest)

	apiV1Router := router.PathPrefix("/api/v1").Subrouter()
	apiV1Router.Methods(http.MethodPost).Path("/scan").HandlerFunc(handler.AcceptScanRequest)
	apiV1Router.Methods(http.MethodGet).Path("/scan/{scan_request_id}/report").HandlerFunc(handler.GetScanReport)
	apiV1Router.Methods(http.MethodGet).Path("/metadata").HandlerFunc(handler.GetMetadata)

	probeRouter := router.PathPrefix("/probe").Subrouter()
	probeRouter.Methods(http.MethodGet).Path("/healthy").HandlerFunc(handler.GetHealthy)
	probeRouter.Methods(http.MethodGet).Path("/ready").HandlerFunc(handler.GetReady)

	if config.API.MetricsEnabled {
		router.Methods(http.MethodGet).Path("/metrics").Handler(handler.metrics.Handler())
	}

	if handler.metrics != nil && config.API.MetricsEnabled {
		return handler.instrument(router)
	}
	return router
}

func (h *requestHandler) logRequest(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		slog.Debug("Request",
			slog.String("addr", r.RemoteAddr),
			slog.String("proto", r.Proto),
			slog.String("method", r.Method),
			slog.String("uri", r.URL.RequestURI()),
		)
		next.ServeHTTP(w, r)
	})
}

func (h *requestHandler) AcceptScanRequest(res http.ResponseWriter, req *http.Request) {
	var scanRequest harbor.ScanRequest
	if err := json.NewDecoder(req.Body).Decode(&scanRequest); err != nil {
		slog.Error("Error while unmarshaling scan request", slog.String("err", err.Error()))
		h.WriteJSONError(res, api.Error{
			HTTPCode: http.StatusBadRequest,
			Message:  fmt.Sprintf("unmarshaling scan request: %s", err.Error()),
		})
		return
	}

	if validationError := h.ValidateScanRequest(scanRequest); validationError != nil {
		slog.Error("Error while validating scan request", slog.String("err", validationError.Message))
		h.WriteJSONError(res, *validationError)
		return
	}

	// Set the default value for capability type if not specified. Native
	// artifacts are SBOM-only and must name the capability explicitly.
	if len(scanRequest.Capabilities) == 0 && !isNativePackage(scanRequest.Artifact.MimeType) {
		scanRequest.Capabilities = append(scanRequest.Capabilities, harbor.Capability{
			Type: harbor.CapabilityTypeVulnerability,
			ProducesMIMETypes: []api.MIMEType{
				api.MimeTypeSecurityVulnerabilityReport,
			},
		})
	}

	scanJobID, err := h.enqueuer.Enqueue(req.Context(), scanRequest)
	if err != nil {
		slog.Error("Error while enqueuing scan job", slog.String("err", err.Error()))
		h.WriteJSONError(res, api.Error{
			HTTPCode: http.StatusInternalServerError,
			Message:  fmt.Sprintf("enqueuing scan job: %s", err.Error()),
		})
		return
	}

	scanResponse := harbor.ScanResponse{ID: scanJobID}

	h.WriteJSON(res, scanResponse, api.MimeTypeScanResponse, http.StatusAccepted)
}

func nativePackageLabel(mimeType string) (string, bool) {
	switch mimeType {
	case api.MimeTypeHarborRPMPackageV1.String():
		return "RPM", true
	case api.MimeTypeHarborAPKPackageV1.String():
		return "APK", true
	default:
		return "", false
	}
}

func isNativePackage(mimeType string) bool {
	_, ok := nativePackageLabel(mimeType)
	return ok
}

func (h *requestHandler) validateArtifactMimeType(mimeType string) *api.Error {
	if mimeType == "" || isNativePackage(mimeType) {
		return nil
	}
	// Reject near-miss native types and package layer media types instead of
	// silently treating them as container image manifests.
	lower := strings.ToLower(mimeType)
	if strings.HasPrefix(lower, "application/vnd.harbor.") ||
		strings.Contains(lower, "rpm") ||
		strings.Contains(lower, "apk") ||
		strings.Contains(lower, "alpine") {
		return &api.Error{
			HTTPCode: http.StatusUnprocessableEntity,
			Message:  fmt.Sprintf("unsupported artifact mime type: %q", mimeType),
		}
	}
	return nil
}

func (h *requestHandler) validateNativePackageCapabilities(label string, capabilities []harbor.Capability) *api.Error {
	if len(capabilities) == 0 {
		return &api.Error{
			HTTPCode: http.StatusUnprocessableEntity,
			Message:  fmt.Sprintf("missing capability for native %s package artifact", label),
		}
	}
	for _, c := range capabilities {
		if c.Type != harbor.CapabilityTypeSBOM {
			return &api.Error{
				HTTPCode: http.StatusUnprocessableEntity,
				Message:  fmt.Sprintf("native %s package artifacts support only SBOM scans", label),
			}
		}
		isSBOMReport := func(m api.MIMEType) bool {
			return m.Type == api.MimeTypeSecuritySBOMReport.Type && m.Subtype == api.MimeTypeSecuritySBOMReport.Subtype
		}
		if label == "APK" {
			// APK packages are strictly SBOM-only: reject any capability that
			// also asks for another report type instead of enqueueing a job
			// that can only fail.
			if len(c.ProducesMIMETypes) != 1 || !isSBOMReport(c.ProducesMIMETypes[0]) {
				return &api.Error{
					HTTPCode: http.StatusUnprocessableEntity,
					Message:  "native APK package artifacts support only SBOM reports",
				}
			}
			continue
		}
		if !slices.ContainsFunc(c.ProducesMIMETypes, isSBOMReport) {
			return &api.Error{
				HTTPCode: http.StatusUnprocessableEntity,
				Message:  fmt.Sprintf("native %s package artifacts support only SBOM reports", label),
			}
		}
	}
	return nil
}

func (h *requestHandler) ValidateScanRequest(req harbor.ScanRequest) *api.Error {
	if err := h.validateArtifactMimeType(req.Artifact.MimeType); err != nil {
		return err
	}

	if err := h.validateCapabilities(req.Capabilities); err != nil {
		return err
	}

	if label, ok := nativePackageLabel(req.Artifact.MimeType); ok {
		if err := h.validateNativePackageCapabilities(label, req.Capabilities); err != nil {
			return err
		}
	}

	if req.Registry.URL == "" {
		return &api.Error{
			HTTPCode: http.StatusUnprocessableEntity,
			Message:  "missing registry.url",
		}
	}

	if _, err := url.ParseRequestURI(req.Registry.URL); err != nil {
		return &api.Error{
			HTTPCode: http.StatusUnprocessableEntity,
			Message:  "invalid registry.url",
		}
	}

	if req.Artifact.Repository == "" {
		return &api.Error{
			HTTPCode: http.StatusUnprocessableEntity,
			Message:  "missing artifact.repository",
		}
	}

	if req.Artifact.Digest == "" {
		return &api.Error{
			HTTPCode: http.StatusUnprocessableEntity,
			Message:  "missing artifact.digest",
		}
	}

	return nil
}

func (h *requestHandler) validateCapabilities(capabilities []harbor.Capability) *api.Error {
	for _, c := range capabilities {
		if len(c.ProducesMIMETypes) == 0 {
			return &api.Error{
				HTTPCode: http.StatusBadRequest,
				Message:  `"enabled_capabilities.produces_mime_types" is missing"`,
			}
		}

		if c.Type != harbor.CapabilityTypeVulnerability && c.Type != harbor.CapabilityTypeSBOM {
			return &api.Error{
				HTTPCode: http.StatusUnprocessableEntity,
				Message:  "invalid scan type",
			}
		}

		if c.Type == harbor.CapabilityTypeSBOM {
			params := lo.FromPtr(c.Parameters)
			if len(params.SBOMMediaTypes) == 0 {
				return &api.Error{
					HTTPCode: http.StatusUnprocessableEntity,
					Message:  "missing SBOM media type",
				}
			}

			for _, mediaType := range params.SBOMMediaTypes {
				if !slices.Contains(harbor.SupportedSBOMMediaTypes, mediaType) {
					return &api.Error{
						HTTPCode: http.StatusUnprocessableEntity,
						Message:  fmt.Sprintf("unsupported SBOM media type: %q", mediaType),
					}
				}
			}
		}
	}
	return nil
}

func (h *requestHandler) GetScanReport(res http.ResponseWriter, req *http.Request) {
	result := "invalid_request"
	defer func() { h.metrics.Inc("report_fetch_total", result) }()
	vars := mux.Vars(req)
	scanJobID, ok := vars[pathVarScanRequestID]
	if !ok {
		slog.Error("scan request id is missing")
		h.WriteJSONError(res, api.Error{
			HTTPCode: http.StatusBadRequest,
			Message:  "missing scan request id",
		})
		return
	}
	reqLog := slog.With(slog.String("scan_job_id", scanJobID))

	var reportMIMEType api.MIMEType
	if err := reportMIMEType.Parse(req.Header.Get(api.HeaderAccept)); err != nil {
		reqLog.Error("Error while parsing the Accept header", slog.String("err", err.Error()))
		h.WriteJSONError(res, api.Error{
			HTTPCode: http.StatusUnsupportedMediaType,
			Message:  fmt.Sprintf("unsupported media type: %q", req.Header.Get(api.HeaderAccept)),
		})
		return
	}
	reqLog = reqLog.With(slog.String("mime_type", reportMIMEType.String()))

	// Decode the query parameters into the struct
	var query harbor.ScanReportQuery
	if err := decoder.Decode(&query, req.URL.Query()); err != nil {
		reqLog.Error("Error while parsing query parameters", slog.String("err", err.Error()))
		h.WriteJSONError(res, api.Error{
			HTTPCode: http.StatusBadRequest,
			Message:  fmt.Sprintf("query parameter error: %s", err),
		})
		return
	} else if reportMIMEType.Equal(api.MimeTypeSecuritySBOMReport) && query.SBOMMediaType == "" {
		slog.Error("SBOM media type is missing")
		h.WriteJSONError(res, api.Error{
			HTTPCode: http.StatusBadRequest,
			Message:  "missing SBOM media type",
		})
		return
	} else if query.SBOMMediaType != "" {
		reqLog = reqLog.With(slog.String("sbom_media_type", string(query.SBOMMediaType)))
	}

	scanJob, err := h.store.Get(req.Context(), job.ScanJobKey{
		ID:        scanJobID,
		MIMEType:  reportMIMEType,
		MediaType: query.SBOMMediaType,
	})
	if err != nil {
		result = "error"
		reqLog.Error("Error while getting scan job", slog.String("err", err.Error()))
		h.WriteJSONError(res, api.Error{
			HTTPCode: http.StatusInternalServerError,
			Message:  fmt.Sprintf("getting scan job: %v", err),
		})
		return
	}

	if scanJob == nil {
		result = "not_found"
		reqLog.Error("Cannot find scan job")
		h.WriteJSONError(res, api.Error{
			HTTPCode: http.StatusNotFound,
			Message:  fmt.Sprintf("cannot find scan job: %v", scanJobID),
		})
		return
	}

	scanJobLog := reqLog.With(slog.String("scan_job_status", scanJob.Status.String()))

	if scanJob.Status == job.Queued || scanJob.Status == job.Pending {
		result = "pending"
		scanJobLog.Debug("Scan job has not finished yet")
		res.Header().Add("Location", req.URL.String())
		res.WriteHeader(http.StatusFound)
		return
	}

	if scanJob.Status == job.Failed {
		result = "failed"
		scanJobLog.Error("Scan job failed", slog.String("err", scanJob.Error))
		h.WriteJSONError(res, api.Error{
			HTTPCode: http.StatusInternalServerError,
			Message:  scanJob.Error,
		})
		return
	}

	if scanJob.Status != job.Finished {
		result = "error"
		scanJobLog.Error("Unexpected scan job status")
		h.WriteJSONError(res, api.Error{
			HTTPCode: http.StatusInternalServerError,
			Message:  fmt.Sprintf("unexpected status %v of scan job %v", scanJob.Status, scanJob.Key.ID),
		})
		return
	}

	result = "ok"
	if age := time.Since(scanJob.FinishedAt); !scanJob.FinishedAt.IsZero() && age >= 0 {
		capability, format := metrics.JobLabels(scanJob.Key)
		h.metrics.Observe("report_fetch_age_seconds", age.Seconds(), capability, format)
	}
	h.WriteJSON(res, scanJob.Report, reportMIMEType, http.StatusOK)
}

func (h *requestHandler) GetMetadata(res http.ResponseWriter, _ *http.Request) {
	properties := map[string]string{
		propertyScannerType: "os-package-vulnerability",

		"org.label-schema.version":    h.info.Version,
		"org.label-schema.build-date": h.info.Date,
		"org.label-schema.vcs-ref":    h.info.Commit,
		"org.label-schema.vcs":        "https://github.com/container-registry/harbor-scanner-trivy",

		"env.SCANNER_TRIVY_SKIP_UPDATE":          strconv.FormatBool(h.config.Trivy.SkipDBUpdate),
		"env.SCANNER_TRIVY_SKIP_JAVA_DB_UPDATE":  strconv.FormatBool(h.config.Trivy.SkipJavaDBUpdate),
		"env.SCANNER_TRIVY_OFFLINE_SCAN":         strconv.FormatBool(h.config.Trivy.OfflineScan),
		"env.SCANNER_TRIVY_IGNORE_UNFIXED":       strconv.FormatBool(h.config.Trivy.IgnoreUnfixed),
		"env.SCANNER_TRIVY_DEBUG_MODE":           strconv.FormatBool(h.config.Trivy.DebugMode),
		"env.SCANNER_TRIVY_INSECURE":             strconv.FormatBool(h.config.Trivy.Insecure),
		"env.SCANNER_TRIVY_VULN_TYPE":            h.config.Trivy.VulnType,
		"env.SCANNER_TRIVY_SECURITY_CHECKS":      h.config.Trivy.Scanners,
		"env.SCANNER_TRIVY_SEVERITY":             h.config.Trivy.Severity,
		"env.SCANNER_TRIVY_TIMEOUT":              h.config.Trivy.Timeout.String(),
		"env.SCANNER_TRIVY_VEX_SOURCE":           h.config.Trivy.VEXSource,
		"env.SCANNER_TRIVY_SKIP_VEX_REPO_UPDATE": strconv.FormatBool(h.config.Trivy.SkipVEXRepoUpdate),
	}

	vi, err := h.wrapper.GetVersion()
	if err != nil {
		slog.Error("Error while retrieving vulnerability DB version", slog.String("err", err.Error()))
	}

	if err == nil && vi.VulnerabilityDB != nil {
		properties[propertyDBUpdatedAt] = vi.VulnerabilityDB.UpdatedAt.Format(time.RFC3339)
	}

	if err == nil && vi.VulnerabilityDB != nil && !h.config.Trivy.SkipDBUpdate {
		properties[propertyDBNextUpdateAt] = vi.VulnerabilityDB.NextUpdate.Format(time.RFC3339)
	}

	if err == nil && vi.JavaDB != nil {
		properties[propertyJavaDBUpdatedAt] = vi.JavaDB.UpdatedAt.Format(time.RFC3339)
	}
	if err == nil && vi.JavaDB != nil && !h.config.Trivy.SkipJavaDBUpdate {
		properties[propertyJavaDBNextUpdateAt] = vi.JavaDB.NextUpdate.Format(time.RFC3339)
	}

	metadata := &harbor.ScannerAdapterMetadata{
		Scanner: harbor.GetScannerMetadata(),
		Capabilities: []harbor.Capability{
			{
				Type: harbor.CapabilityTypeVulnerability,
				ConsumesMIMETypes: []string{
					api.MimeTypeOCIImageManifest.String(),
					api.MimeTypeDockerImageManifestV2.String(),
				},
				ProducesMIMETypes: []api.MIMEType{
					api.MimeTypeSecurityVulnerabilityReport,
				},
			},
			{
				Type: harbor.CapabilityTypeSBOM,
				ConsumesMIMETypes: []string{
					api.MimeTypeOCIImageManifest.String(),
					api.MimeTypeDockerImageManifestV2.String(),
					api.MimeTypeHarborRPMPackageV1.String(),
					api.MimeTypeHarborAPKPackageV1.String(),
				},
				ProducesMIMETypes: []api.MIMEType{
					api.MimeTypeSecuritySBOMReport,
				},
				AdditionalAttributes: &harbor.CapabilityAttributes{
					SBOMMediaTypes: []api.MediaType{
						api.MediaTypeSPDX,
						api.MediaTypeCycloneDX,
					},
				},
			},
		},
		Properties: properties,
	}
	h.WriteJSON(res, metadata, api.MimeTypeMetadata, http.StatusOK)
}

func (h *requestHandler) GetHealthy(res http.ResponseWriter, req *http.Request) {
	res.WriteHeader(http.StatusOK)
}

// Readiness covers only what stops this pod from serving: the job backend, the
// read loop and the Trivy binary. Database presence, disk space and the
// analysis cache are deliberately left out. Readiness 503 takes the pod out of
// the Service, Harbor's metadata ping then fails, its Metadata goes nil, and a
// scan-all in that state finishes as Success having scanned nothing. A stale
// database still produces reports, so it belongs in an alert, not here.
//
// A component this process does not own is not checked: the API can be built
// without a worker, and then delivery is somebody else's pod to report on.
func (h *requestHandler) GetReady(res http.ResponseWriter, req *http.Request) {
	failed := map[string]string{}
	check := func(name string, err error) {
		h.metrics.Set("ready", boolValue(err == nil), name)
		if err != nil {
			failed[name] = err.Error()
		}
	}
	if h.worker != nil {
		check("queue", h.worker.Healthy(req.Context()))
		check("worker", h.worker.Active())
	}
	if h.wrapper != nil {
		check("binary", h.wrapper.Available())
	}
	if len(failed) == 0 {
		res.WriteHeader(http.StatusOK)
		return
	}
	slog.Warn("Readiness check failed", slog.Any("failed", failed))
	h.WriteJSON(res, struct {
		Ready  bool              `json:"ready"`
		Failed map[string]string `json:"failed"`
	}{Failed: failed}, api.MimeTypeError, http.StatusServiceUnavailable)
}

func boolValue(b bool) float64 {
	if b {
		return 1
	}
	return 0
}

// Preserve response-controller access while recording status, including unmatched
// routes. The API does not stream or hijack connections.
type metricResponse struct {
	http.ResponseWriter
	code int
}

func (w *metricResponse) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func (w *metricResponse) WriteHeader(code int) {
	if w.code == 0 {
		w.code = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *metricResponse) Write(p []byte) (int, error) {
	if w.code == 0 {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(p)
}

func (h *requestHandler) instrument(router *mux.Router) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path == "/metrics" || req.URL.Path == "/probe/ready" || req.URL.Path == "/probe/healthy" {
			router.ServeHTTP(w, req)
			return
		}
		route := "unmatched"
		var match mux.RouteMatch
		if router.Match(req, &match) && match.Route != nil {
			if template, err := match.Route.GetPathTemplate(); err == nil {
				route = template
			}
		}
		started := time.Now()
		response := &metricResponse{ResponseWriter: w}
		router.ServeHTTP(response, req)
		if response.code == 0 {
			response.code = http.StatusOK
		}
		h.metrics.Inc("http_requests_total", route, req.Method, strconv.Itoa(response.code))
		h.metrics.Observe("http_request_duration_seconds", time.Since(started).Seconds(), route, req.Method)
	})
}
