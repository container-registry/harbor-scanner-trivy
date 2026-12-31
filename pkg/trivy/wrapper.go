package trivy

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"golang.org/x/xerrors"

	"github.com/container-registry/harbor-scanner-trivy/pkg/etc"
	"github.com/container-registry/harbor-scanner-trivy/pkg/ext"
	"github.com/container-registry/harbor-scanner-trivy/pkg/metrics"
)

type Format string

const (
	trivyCmd = "trivy"

	// Harbor shows the detail in its scan status, so it carries the tail of the
	// diagnostics, where the failure is reported, not the whole output.
	detailLimit = 4 << 10

	FormatJSON      Format = "json"
	FormatSPDX      Format = "spdx-json"
	FormatCycloneDX Format = "cyclonedx"
)

type ImageRef struct {
	Name   string
	Auth   RegistryAuth
	NonSSL bool
}

type ScanOption struct {
	Format Format
	// ArtifactMIMEType is the native artifact type from the Harbor request.
	// Empty for container images.
	ArtifactMIMEType string
}

// RegistryAuth wraps registry credentials.
type RegistryAuth interface{}

type NoAuth struct{}

type BasicAuth struct {
	Username string
	Password string
}

type BearerAuth struct {
	Token string
}

type Wrapper interface {
	Scan(ctx context.Context, imageRef ImageRef, opt ScanOption) (Report, error)
	GetVersion() (VersionInfo, error)
	// Available reports whether the Trivy binary can be executed at all.
	Available() error
}

type wrapper struct {
	metrics    *metrics.Recorder
	config     etc.Trivy
	ambassador ext.Ambassador
	binary     binaryCheck
	// Root for the private TMPDIR each child gets; see tempdir.go.
	tempRoot *TempRoot
	// One line per process: a cache the adapter cannot read is one fault, not
	// one per metadata poll.
	versionDecode sync.Once
}

// binaryCheck caches the PATH lookup. Readiness is polled every few seconds and
// the answer changes only when the image or a mount does.
type binaryCheck struct {
	mu      sync.Mutex
	checked time.Time
	err     error
}

const binaryCheckTTL = time.Minute

func (w *wrapper) Available() error {
	w.binary.mu.Lock()
	defer w.binary.mu.Unlock()
	if !w.binary.checked.IsZero() && time.Since(w.binary.checked) < binaryCheckTTL {
		return w.binary.err
	}
	_, err := w.ambassador.LookPath(trivyCmd)
	w.binary.checked, w.binary.err = time.Now(), err
	return err
}

func NewWrapper(config etc.Trivy, ambassador ext.Ambassador, tempRoot *TempRoot, recorders ...*metrics.Recorder) Wrapper {
	backend := config.CacheBackend
	if strings.HasPrefix(backend, "redis") {
		backend = "redis"
	}
	slog.Info("Trivy scan cache configured", "backend", backend, "ttl", config.CacheTTL)
	return &wrapper{
		metrics:    metrics.Optional(recorders),
		config:     config,
		ambassador: ambassador,
		tempRoot:   tempRoot,
	}
}

func (w *wrapper) Scan(ctx context.Context, imageRef ImageRef, opt ScanOption) (Report, error) {
	if spec, ok := nativePackageSpecFor(opt.ArtifactMIMEType); ok && opt.Format != FormatSPDX && opt.Format != FormatCycloneDX {
		return Report{}, &ScanError{
			Category: ErrCategoryUnsupportedArtifact,
			ImageRef: imageRef.Name,
			Detail:   fmt.Sprintf("native %s package artifacts support only SBOM reports", spec.label),
		}
	}
	if w.config.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, w.config.Timeout)
		defer cancel()
	}
	report, usedAccessory, err := w.scan(ctx, imageRef, opt, w.useSBOMAccessory(opt))
	if err == nil && usedAccessory {
		w.metrics.Inc("sbom_accessory_events_total", "reuse_success")
	}
	if err != nil && usedAccessory && ctx.Err() == nil {
		w.metrics.Inc("sbom_accessory_events_total", "fallback")
		slog.Warn("SBOM accessory scan failed, retrying as image scan",
			slog.String("image_ref", imageRef.Name),
			slog.String("err", err.Error()))
		report, _, err = w.scan(ctx, imageRef, opt, false)
	}
	return report, err
}

// useSBOMAccessory reports whether the scan may be served from a pre-existing
// SBOM accessory. Only vulnerability scans qualify: SBOM generation must read
// the image, and secret/misconfig scanners need image content an SBOM lacks.
func (w *wrapper) useSBOMAccessory(opt ScanOption) bool {
	if !w.config.UseSBOMAccessory || opt.Format != FormatJSON {
		return false
	}
	for _, s := range strings.Split(w.config.Scanners, ",") {
		if strings.TrimSpace(s) != "vuln" {
			return false
		}
	}
	return true
}

func (w *wrapper) scan(ctx context.Context, imageRef ImageRef, opt ScanOption, useSBOMAccessory bool) (Report, bool, error) {
	logger := slog.With(slog.String("image_ref", imageRef.Name))
	logger.Debug("Started scanning")

	var target ScanTarget
	var err error
	if isNativePackage(opt.ArtifactMIMEType) {
		target, err = newNativePackageTarget(ctx, imageRef, opt.ArtifactMIMEType, w.config, w.ambassador, w.tempRoot)
	} else {
		target, err = newTarget(ctx, imageRef, w.config, w.ambassador, useSBOMAccessory, w.metrics)
	}
	if err != nil {
		return Report{}, false, xerrors.Errorf("creating scan target: %w", err)
	}
	defer func() {
		if err = target.Clean(); err != nil {
			logger.Warn("Error while removing sbom tmp file", slog.String("err", err.Error()))
		}
	}()

	reportFile, err := w.ambassador.TempFile(w.config.ReportsDir, "scan_report_*.json")
	if err != nil {
		return Report{}, target.fromAccessory, xerrors.Errorf("creating scan report tmp file: %w", err)
	}
	logger.Debug("Saving scan report to tmp file", slog.String("path", reportFile.Name()))
	defer func() {
		if err = reportFile.Close(); err != nil {
			logger.Warn("Error while closing scan report tmp file", slog.String("err", err.Error()))
		}
		logger.Debug("Removing scan report tmp file", slog.String("path", reportFile.Name()))
		if err = os.Remove(reportFile.Name()); err != nil {
			logger.Warn("Error while removing scan report tmp file", slog.String("err", err.Error()))
		}
	}()

	// The child gets a TMPDIR of the adapter's making, so the layers it extracts
	// go somewhere the adapter can identify and remove. Nothing else can: Trivy
	// names its own scratch directory randomly. See tempdir.go.
	childTemp, err := w.childTempDir()
	if err != nil {
		return Report{}, target.fromAccessory, xerrors.Errorf("creating the child temp directory: %w", err)
	}
	defer func() {
		if err := os.RemoveAll(childTemp); err != nil {
			logger.Warn("Error while removing the child temp directory",
				slog.String("path", childTemp), slog.String("err", err.Error()))
		}
	}()

	cmd, err := w.prepareScanCmd(ctx, target, reportFile.Name(), opt, childTemp)
	if err != nil {
		return Report{}, target.fromAccessory, xerrors.Errorf("preparing scan command: %w", err)
	}

	logger.Debug("Exec command with args", slog.String("path", cmd.Path),
		slog.String("args", strings.Join(cmd.Args, " ")))

	stdout, stderr, err := w.metrics.Run(ctx, string(target.kind), cmd, w.ambassador.RunCmd)
	// The report goes to --output, so stdout holds diagnostics at most. Fall
	// back to it for binaries and wrappers that do not log to stderr.
	diagnostics := string(stderr)
	if strings.TrimSpace(diagnostics) == "" {
		diagnostics = string(stdout)
	}
	if err != nil {
		// Classify before redaction: a short password may also occur in an error keyword.
		category := classifyTrivyError(diagnostics)
		output := w.redactCacheCredentials(diagnostics)
		targetName, _ := target.Name()
		logger.Error("Running trivy failed",
			slog.String("exit_code", fmt.Sprintf("%d", exitCode(cmd))),
			slog.String("std_err", output),
			slog.String("std_out", w.redactCacheCredentials(string(stdout))),
			slog.String("category", string(category)),
		)
		return Report{}, target.fromAccessory, &ScanError{
			Category:  category,
			Retryable: retryable(category),
			ImageRef:  targetName,
			Detail:    tail(output, detailLimit),
			Cause:     &redactedError{cause: err, message: w.redactCacheCredentials(err.Error())},
		}
	}

	logger.Debug("Running trivy finished",
		slog.String("exit_code", fmt.Sprintf("%d", exitCode(cmd))),
		slog.String("std_err", w.redactCacheCredentials(diagnostics)),
	)

	report, gap, err := w.parseReport(opt.Format, reportFile)
	if err != nil {
		return Report{}, target.fromAccessory, &ScanError{
			Category: ErrCategoryReportParse,
			ImageRef: imageRef.Name,
			Detail:   err.Error(),
			Cause:    err,
		}
	}
	if gap != "" && w.scansOSPackages() {
		logger.Warn("OS packages were not checked for vulnerabilities", slog.String("reason", gap))
	}
	if target.nativeMIMEType != "" {
		if err := validateNativePackageInventory(target.nativeMIMEType, opt.Format, report.SBOM); err != nil {
			return Report{}, target.fromAccessory, &ScanError{
				Category: ErrCategoryUnscannable,
				ImageRef: imageRef.Name,
				Detail:   err.Error(),
				Cause:    err,
			}
		}
	}
	return report, target.fromAccessory, nil
}

// scansOSPackages reports whether the configuration asks Trivy to match OS
// packages against vulnerabilities.
func (w *wrapper) scansOSPackages() bool {
	return listContains(w.config.VulnType, "os") && listContains(w.config.Scanners, "vuln")
}

func listContains(list, item string) bool {
	for _, s := range strings.Split(list, ",") {
		if strings.TrimSpace(s) == item {
			return true
		}
	}
	return false
}

// parseReport also returns why a vulnerability report covers no OS packages,
// or an empty string when it covers them.
func (w *wrapper) parseReport(format Format, reportFile io.Reader) (Report, string, error) {
	switch format {
	case FormatJSON:
		return w.parseJSONReport(reportFile)
	case FormatSPDX, FormatCycloneDX:
		report, err := w.parseSBOM(reportFile)
		return report, "", err
	}
	return Report{}, "", xerrors.Errorf("unsupported format %s", format)
}

func (w *wrapper) parseJSONReport(reportFile io.Reader) (Report, string, error) {
	var scanReport ScanReport
	if err := json.NewDecoder(reportFile).Decode(&scanReport); err != nil {
		return Report{}, "", xerrors.Errorf("report json decode error: %w", err)
	}

	if scanReport.SchemaVersion != SchemaVersion {
		return Report{}, "", xerrors.Errorf("unsupported schema %d, expected %d", scanReport.SchemaVersion, SchemaVersion)
	}

	var vulnerabilities []Vulnerability
	for _, scanResult := range scanReport.Results {
		slog.Debug("Parsing vulnerabilities", slog.String("target", scanResult.Target))
		vulnerabilities = append(vulnerabilities, scanResult.Vulnerabilities...)
	}

	return Report{
		Vulnerabilities: vulnerabilities,
	}, scanReport.osPackagesGap(), nil
}

func (w *wrapper) parseSBOM(reportFile io.Reader) (Report, error) {
	var doc any
	if err := json.NewDecoder(reportFile).Decode(&doc); err != nil {
		return Report{}, xerrors.Errorf("sbom json decode error: %w", err)
	}
	return Report{SBOM: doc}, nil
}

// childTempDir creates a scratch directory for one child under this process's
// root. The root is created on demand rather than at construction, so a sweep
// of the temp filesystem between scans cannot leave the adapter without one.
func (w *wrapper) childTempDir() (string, error) {
	if err := os.MkdirAll(w.tempRoot.Path(), 0o700); err != nil {
		return "", err
	}
	return os.MkdirTemp(w.tempRoot.Path(), "scan-")
}

func (w *wrapper) prepareScanCmd(ctx context.Context, target ScanTarget, outputFile string, opt ScanOption, childTemp string) (*exec.Cmd, error) {
	args := []string{
		string(target.kind), // subcommand
		"--no-progress",
		"--severity",
		w.config.Severity,
		"--vuln-type",
		w.config.VulnType,
		"--format",
		string(opt.Format),
		"--output",
		outputFile,
		"--cache-dir",
		w.config.CacheDir,
		"--timeout",
		w.config.Timeout.String(),
	}

	// osPackagesGap counts the packages. TRIVY_LIST_ALL_PKGS or a Trivy
	// configuration file could turn the package list off.
	if opt.Format == FormatJSON && w.scansOSPackages() {
		args = append(args, "--list-all-pkgs")
	}

	if target.kind == TargetImage {
		// With a vulnerability scanner enabled, Trivy drops the packages of an
		// OS it has no vulnerability data for, so an SBOM would lack them.
		if opt.Format == FormatJSON {
			args = append(args, "--scanners", w.config.Scanners)
		}
		// Image flags are rejected by the sbom subcommand.
		if w.config.ImageSrc != "" {
			args = append(args, "--image-src", w.config.ImageSrc)
		}
		if w.config.MaxImageSize != "" {
			args = append(args, "--max-image-size", w.config.MaxImageSize)
		}
		if w.config.FilePatterns != "" {
			args = append(args, "--file-patterns", w.config.FilePatterns)
		}
	}

	if w.config.SkipVersionCheck {
		args = append(args, "--skip-version-check")
	}

	if w.config.DisableTelemetry {
		args = append(args, "--disable-telemetry")
	}

	if w.config.IgnoreUnfixed {
		args = append(args, "--ignore-unfixed")
	}

	if w.config.SkipDBUpdate {
		args = append(args, "--skip-db-update")
	}

	if w.config.SkipJavaDBUpdate {
		args = append(args, "--skip-java-db-update")
	}

	if w.config.OfflineScan {
		args = append(args, "--offline-scan")
	}

	if w.config.IgnorePolicy != "" {
		args = append(args, "--ignore-policy", w.config.IgnorePolicy)
	}

	if w.config.DBRepository != "" {
		args = append(args, "--db-repository", w.config.DBRepository)
	}

	if w.config.JavaDBRepository != "" {
		args = append(args, "--java-db-repository", w.config.JavaDBRepository)
	}

	if w.config.DebugMode {
		args = append(args, "--debug")
	}

	if w.config.Insecure || target.NonSSL() {
		args = append(args, "--insecure")
	}

	if w.config.VEXSource != "" {
		args = append(args, "--vex", w.config.VEXSource)
	}

	if w.config.SkipVEXRepoUpdate {
		args = append(args, "--skip-vex-repo-update")
	}

	targetName, err := target.Name()
	if err != nil {
		return nil, xerrors.Errorf("get target name: %w", err)
	}
	args = append(args, targetName)

	name, err := w.ambassador.LookPath(trivyCmd)
	if err != nil {
		return nil, err
	}

	cmd := exec.CommandContext(ctx, name, args...)
	cmd.WaitDelay = time.Second

	cmd.Env = w.cacheEnv(w.ambassador.Environ())
	cmd.Env = setEnv(cmd.Env, "TMPDIR="+childTemp)
	if target.kind == TargetFilesystem && isNativeRPMPackage(target.nativeMIMEType) {
		cmd.Env = setEnv(cmd.Env, "TRIVY_EXPERIMENTAL_RPM_ARCHIVE=true")
	}
	if limit := childGoMemLimit(w.config.ChildGoMemLimit); limit != "" {
		cmd.Env = setEnv(cmd.Env, "GOMEMLIMIT="+limit)
	}

	switch a := target.Auth().(type) {
	case NoAuth:
	case BasicAuth:
		cmd.Env = append(cmd.Env,
			fmt.Sprintf("TRIVY_USERNAME=%s", a.Username),
			fmt.Sprintf("TRIVY_PASSWORD=%s", a.Password))
	case BearerAuth:
		cmd.Env = append(cmd.Env,
			fmt.Sprintf("TRIVY_REGISTRY_TOKEN=%s", a.Token))
	default:
		return nil, fmt.Errorf("invalid auth type %T", a)
	}

	if strings.TrimSpace(w.config.GitHubToken) != "" {
		cmd.Env = append(cmd.Env, fmt.Sprintf("GITHUB_TOKEN=%s", w.config.GitHubToken))
	}

	return cmd, nil
}

// Keep errors.Is/As useful without exposing credentials in formatted errors.
type redactedError struct {
	cause   error
	message string
}

func (e *redactedError) Error() string { return e.message }
func (e *redactedError) Unwrap() error { return e.cause }

func (w *wrapper) redactCacheCredentials(text string) string {
	u, err := url.Parse(w.config.CacheBackend)
	if err != nil || u.User == nil {
		return text
	}
	text = strings.ReplaceAll(text, w.config.CacheBackend, "redis://[redacted]")
	if u.Scheme == "rediss" {
		text = strings.ReplaceAll(text, "redis://"+strings.TrimPrefix(w.config.CacheBackend, "rediss://"), "redis://[redacted]")
	}
	text = strings.ReplaceAll(text, u.User.String(), "[redacted]")
	if password, ok := u.User.Password(); ok && password != "" {
		// URL userinfo encoding differs from QueryEscape (notably spaces).
		encoded := strings.TrimPrefix(url.UserPassword("", password).String(), ":")
		text = strings.ReplaceAll(text, encoded, "[redacted]")
		text = strings.ReplaceAll(text, url.QueryEscape(password), "[redacted]")
		text = strings.ReplaceAll(text, password, "[redacted]")
	}
	return text
}

// Pass cache credentials through the child environment, never command arguments.
// Explicit adapter settings take precedence over inherited native Trivy settings.
func (w *wrapper) cacheEnv(env []string) []string {
	if w.config.CacheBackend == "" {
		return env
	}
	backend, enableTLS := w.config.CacheBackend, w.config.CacheRedisTLS
	// Trivy selects the Redis backend only for redis://; preserve rediss://
	// semantics by enabling its separate TLS option before normalizing the URL.
	if strings.HasPrefix(backend, "rediss://") {
		backend = "redis://" + strings.TrimPrefix(backend, "rediss://")
		enableTLS = true
	}
	return setEnv(env,
		"TRIVY_CACHE_BACKEND="+backend,
		"TRIVY_CACHE_TTL="+w.config.CacheTTL.String(),
		fmt.Sprintf("TRIVY_REDIS_TLS=%t", enableTLS),
		"TRIVY_REDIS_CA="+w.config.CacheRedisCA,
		"TRIVY_REDIS_CERT="+w.config.CacheRedisCert,
		"TRIVY_REDIS_KEY="+w.config.CacheRedisKey,
	)
}

// setEnv replaces any inherited entry for the same key, so an adapter setting
// always wins over what the pod environment happens to carry.
func setEnv(env []string, values ...string) []string {
	for _, value := range values {
		key, _, _ := strings.Cut(value, "=")
		filtered := make([]string, 0, len(env)+1)
		for _, entry := range env {
			if !strings.HasPrefix(entry, key+"=") {
				filtered = append(filtered, entry)
			}
		}
		env = append(filtered, value)
	}
	return env
}

// fatalMarker delimits Trivy's fatal report, "<RFC3339>\tFATAL\t<message>".
const fatalMarker = "\tFATAL\t"

// fatalDiagnostics narrows the output to Trivy's fatal report, which carries
// the whole wrapped error chain and continues on the following lines under
// --debug. Everything above it is routine logging, and some of it reads like a
// failure: a database mirror that is unreachable logs "Failed to download
// artifact" and then succeeds from the next repository. Classifying the full
// buffer turned such a scan, fatal on a registry 401, into a retryable
// db_download. Output without a fatal report, from a child that was killed,
// is classified whole as before.
func fatalDiagnostics(output string) string {
	if i := strings.LastIndex(output, fatalMarker); i >= 0 {
		return output[i:]
	}
	return output
}

// classifyTrivyError categorizes Trivy CLI errors by pattern-matching the output.
func classifyTrivyError(output string) ScanErrorCategory {
	lower := strings.ToLower(fatalDiagnostics(output))
	dbDownload := strings.Contains(lower, "failed to download artifact") ||
		strings.Contains(lower, "db error:") ||
		(strings.Contains(lower, "java db") && strings.Contains(lower, "error"))
	// Infrastructure failures are matched first: their messages routinely also
	// carry the generic keywords ("error", "timeout") matched further down.
	switch {
	// A bare 429 also appears in digests, byte counts and CVE identifiers, so
	// the status needs the words around it.
	case strings.Contains(lower, "toomanyrequests") ||
		strings.Contains(lower, "429 too many requests") ||
		strings.Contains(lower, "status 429") ||
		strings.Contains(lower, "status: 429") ||
		strings.Contains(lower, "status code 429") ||
		// Trivy formats some of its own fetches as "unexpected status code: %d".
		strings.Contains(lower, "status code: 429"):
		return ErrCategoryRateLimit
	// Terminal schema and flag complaints precede the download rules: Trivy
	// wraps them in "DB error:" and "Java DB error:", which the retryable
	// download rules below would otherwise swallow.
	// Not "trivy version is old": trivy logs that on its own ERROR line
	// (v0.74.0 pkg/db/db.go:140) and returns the schema text below as the
	// fatal, so fatalDiagnostics has already dropped it by here.
	case strings.Contains(lower, "--skip-db-update cannot be specified") ||
		(strings.Contains(lower, "--skip-java-db-update") && strings.Contains(lower, "cannot be specified")) ||
		(strings.Contains(lower, "doesn't match") && strings.Contains(lower, "schema")):
		return ErrCategoryDBSchema
	// Trivy's analysis cache is a bolt file it opens through the same wrappers
	// as a database download, so a cache fault reports "DB error:" too. It is a
	// local storage problem, not a mirror problem, and recognizing it first is
	// what keeps the two apart.
	case strings.Contains(lower, "redis cache") ||
		strings.Contains(lower, "layer cache missing") ||
		strings.Contains(lower, "cache may be in use") ||
		strings.Contains(lower, "unable to initialize fs cache") ||
		strings.Contains(lower, "unable to open cache db") ||
		strings.Contains(lower, "failed to create cache dir") ||
		// The bbolt file at <cache-dir>/fanal/fanal.db, not a repository whose
		// name happens to end in "fanal.db": this rule runs before the auth
		// rules, so a loose match would report a 401 on such a repository as a
		// retryable cache fault.
		strings.Contains(lower, "fanal/fanal.db"):
		return ErrCategoryCache
	// A 401/403 on the database artifact is the registry refusing the adapter,
	// which no retry fixes, so authentication is settled before the retryable
	// download rules claim the message.
	case !isAuthenticationErrorMessage(lower) && dbDownload:
		return ErrCategoryDBDownload
	case strings.Contains(lower, "unsupported artifact type"):
		return ErrCategoryUnsupportedArtifact
	}
	switch {
	// A NOT_FOUND from a database mirror is not the scanned artifact missing;
	// such a failure only gets here because it also carries a 401/403.
	case !dbDownload && isArtifactNotFoundMessage(lower):
		return ErrCategoryArtifactNotFound
	case isAuthenticationErrorMessage(lower):
		return ErrCategoryAuth
	case strings.Contains(lower, "connection refused") || strings.Contains(lower, "no such host") || strings.Contains(lower, "dial tcp"):
		return ErrCategoryNetwork
	case strings.Contains(lower, "timeout") || strings.Contains(lower, "deadline exceeded"):
		return ErrCategoryTimeout
	case strings.Contains(lower, "failed to extract the archive") || strings.Contains(lower, "unexpected eof"):
		return ErrCategoryUnscannable
	default:
		return ErrCategoryTrivyExec
	}
}

func (w *wrapper) GetVersion() (VersionInfo, error) {
	// Harbor polls metadata about twice a minute. Reuse the background probe
	// while it is current instead of starting a Trivy process per poll.
	if cached, generation, ok := w.metrics.CachedVersion(); ok {
		var vi VersionInfo
		if err := json.Unmarshal(cached, &vi); err != nil {
			// The probe accepted output this cannot read, so the two disagree
			// about what the engine says. Running the command per poll instead
			// is the cost the cache exists to avoid, and it would hide the
			// disagreement, so report it once and fail the call. Only these
			// bytes go: a probe may have replaced them while this decoded.
			w.metrics.DiscardVersion(generation)
			w.versionDecode.Do(func() {
				slog.Error("Cached Trivy version output cannot be decoded",
					slog.String("err", err.Error()))
			})
			return VersionInfo{}, fmt.Errorf("decoding the cached trivy version: %w", err)
		}
		return vi, nil
	}

	cmd, err := w.prepareVersionCmd()
	if err != nil {
		return VersionInfo{}, fmt.Errorf("failed preparing trivy version command: %w", err)
	}

	versionOutput, versionErrors, err := w.metrics.Run(context.Background(), "version", cmd, w.ambassador.RunCmd)
	if err != nil {
		return VersionInfo{}, fmt.Errorf("failed running trivy version command: %w: %v", err, string(versionErrors))
	}

	var vi VersionInfo
	err = json.Unmarshal(versionOutput, &vi)
	if err != nil {
		return VersionInfo{}, fmt.Errorf("failed parsing trivy version output: %w", err)
	}

	return vi, nil
}

func (w *wrapper) prepareVersionCmd() (*exec.Cmd, error) {
	args := []string{
		"--cache-dir",
		w.config.CacheDir,
		"version",
		"--format",
		"json",
	}

	name, err := w.ambassador.LookPath(trivyCmd)
	if err != nil {
		return nil, err
	}

	cmd := exec.Command(name, args...)
	return cmd, nil
}

func tail(text string, limit int) string {
	if len(text) <= limit {
		return text
	}
	return strings.ToValidUTF8(text[len(text)-limit:], "")
}

func exitCode(cmd *exec.Cmd) int {
	if cmd.ProcessState == nil {
		return -1
	}
	return cmd.ProcessState.ExitCode()
}
