//go:build component

package component

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/container-registry/harbor-scanner-trivy/pkg/http/api"

	"github.com/container-registry/harbor-scanner-trivy/pkg/harbor"
	"github.com/container-registry/harbor-scanner-trivy/test/component/docker"
	"github.com/container-registry/harbor-scanner-trivy/test/component/scanner"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	tc "github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

// versionsEnv is the repository's pin file, relative to this package.
const versionsEnv = "../../versions.env"

// patchesDir holds the patches applied to the Trivy source.
const patchesDir = "../../patches/trivy"

// trivyVersionRegexp matches the Scanner.Version the image stamps,
// "<version> (<short-sha>)", or "<version> (<short-sha>+patched.<names>)" when
// patchesDir has patches. The version comes from TRIVY_BASE_IMAGE_VERSION
// in versions.env, the pin the image is built FROM, so a Trivy bump needs no
// test change; the sha changes with every bump and is matched by pattern.
func trivyVersionRegexp(t *testing.T) *regexp.Regexp {
	t.Helper()
	data, err := os.ReadFile(versionsEnv)
	require.NoError(t, err)
	m := regexp.MustCompile(`(?m)^TRIVY_BASE_IMAGE_VERSION=(\S+)$`).FindSubmatch(data)
	require.NotNil(t, m, "TRIVY_BASE_IMAGE_VERSION missing from %s", versionsEnv)

	patches, err := filepath.Glob(filepath.Join(patchesDir, "*.patch"))
	require.NoError(t, err)
	var suffix string
	if len(patches) > 0 {
		suffix = "+patched"
	}
	for _, p := range patches {
		suffix += "." + strings.TrimSuffix(filepath.Base(p), ".patch")
	}
	return regexp.MustCompile(`^` + regexp.QuoteMeta(string(m[1])) + ` \([0-9a-f]{8,}` + regexp.QuoteMeta(suffix) + `\)$`)
}

func assertTrivyScanner(t *testing.T, s harbor.Scanner) {
	t.Helper()
	assert.Equal(t, "Trivy", s.Name)
	assert.Equal(t, "Aqua Security", s.Vendor)
	assert.Regexp(t, trivyVersionRegexp(t), s.Version)
}

const (
	registryImage       = "registry:2"
	registryPort        = "5443/tcp"
	registryInternalURL = "https://registry:5443"
	registryUsername    = "testuser"
	registryPassword    = "testpassword"
)

const (
	adapterPort = "8080/tcp"
)

// TEST_ADAPTER_IMAGE is set by `task test:component` to the locally built image tag.
var adapterImage = cmp.Or(os.Getenv("TEST_ADAPTER_IMAGE"), "harbor-scanner-trivy:dev")

type LogConsumer struct {
	Msgs []string
}

func (g *LogConsumer) Accept(l tc.Log) {
	g.Msgs = append(g.Msgs, string(l.Content))
}

func TestComponent(t *testing.T) {
	if testing.Short() {
		t.Skip("A component test")
	}

	baseDir, err := filepath.Abs(".")
	require.NoError(t, err)

	ctx := context.TODO()
	testNetwork := "component-test-" + rand.Text()
	dp, err := tc.NewDockerProvider()
	require.NoError(t, err)
	nt, err := dp.CreateNetwork(ctx, tc.NetworkRequest{ //nolint:staticcheck // migrating to network.New is a separate change
		Name: testNetwork,
	})
	require.NoError(t, err)
	defer func() { _ = nt.Remove(ctx) }()

	redisC, err := dp.CreateContainer(ctx,
		tc.ContainerRequest{
			Image:          "redis:7.4",
			Networks:       []string{testNetwork},
			NetworkAliases: map[string][]string{testNetwork: {"redis"}},
			WaitingFor:     wait.ForLog("Ready to accept connections"),
		})
	require.NoError(t, err)
	err = redisC.Start(ctx)
	require.NoError(t, err)
	defer func() { _ = redisC.Terminate(ctx) }()
	registryC, err := dp.CreateContainer(ctx,
		tc.ContainerRequest{
			Image:          registryImage,
			Networks:       []string{testNetwork},
			NetworkAliases: map[string][]string{testNetwork: {"registry"}},
			ExposedPorts:   []string{registryPort},
			Env: map[string]string{
				"REGISTRY_HTTP_ADDR":            "0.0.0.0:5443",
				"REGISTRY_HTTP_TLS_CERTIFICATE": "/certs/cert.pem",
				"REGISTRY_HTTP_TLS_KEY":         "/certs/key.pem",
				"REGISTRY_AUTH":                 "htpasswd",
				"REGISTRY_AUTH_HTPASSWD_PATH":   "/auth/htpasswd",
				"REGISTRY_AUTH_HTPASSWD_REALM":  "Registry Realm",
			},
			Mounts: tc.ContainerMounts{
				tc.BindMount(filepath.Join(baseDir, "data", "registry", "certs"), "/certs"), //nolint:staticcheck // migrating off BindMount is a separate change
				tc.BindMount(filepath.Join(baseDir, "data", "registry", "auth"), "/auth"),   //nolint:staticcheck // migrating off BindMount is a separate change
			},
			WaitingFor: wait.ForLog("listening on [::]:5443"),
		})

	require.NoError(t, err)
	err = registryC.Start(ctx)
	require.NoError(t, err)
	defer func() { _ = registryC.Terminate(ctx) }()

	adapterC, err := dp.CreateContainer(ctx, tc.ContainerRequest{
		Image:        adapterImage,
		Networks:     []string{testNetwork},
		ExposedPorts: []string{adapterPort},
		Env: map[string]string{
			"SCANNER_LOG_LEVEL":      "trace",
			"SCANNER_REDIS_URL":      "redis://redis:6379",
			"SCANNER_TRIVY_INSECURE": "true",
		},
		WaitingFor: wait.ForLog("Starting API server without TLS"),
	})
	require.NoError(t, err)
	err = adapterC.Start(ctx)
	require.NoError(t, err)
	defer func() { _ = adapterC.Terminate(ctx) }()

	adapterLogs := &LogConsumer{}
	err = adapterC.StartLogProducer(ctx)
	require.NoError(t, err)
	defer func() {
		_ = adapterC.StopLogProducer()
		if t.Failed() {
			t.Logf("adapter logs\n%v", adapterLogs.Msgs)
		}
	}()
	adapterC.FollowOutput(adapterLogs)

	registryExternalURL, err := GetRegistryExternalURL(registryC, registryPort)
	require.NoError(t, err)

	adapterURL, err := GetAdapterURL(adapterC, adapterPort)
	require.NoError(t, err)

	config := docker.RegistryConfig{
		URL:      registryExternalURL,
		Username: registryUsername,
		Password: registryPassword,
	}

	const (
		repository = "alpine"
		tag        = "3.14"
	)
	imageRef := fmt.Sprintf("%s:%s", repository, tag)

	// 0. Download a test image from DockerHub, tag it and push to the test registry.
	artifactDigest, err := docker.ReplicateImage(imageRef, config)
	require.NoError(t, err)

	artifact := harbor.Artifact{
		Repository: repository,
		Digest:     artifactDigest.String(),
	}

	t.Run("scan image for vulnerabilities", func(t *testing.T) {
		c := scanner.NewClient(adapterURL)

		// 1. Send ScanRequest to Scanner Adapter.
		resp, err := c.RequestScan(harbor.ScanRequest{
			Registry: harbor.Registry{
				URL:           registryInternalURL,
				Authorization: config.GetBasicAuthorization(),
			},
			Artifact: artifact,
		})
		require.NoError(t, err)

		// 2. Poll Scanner Adapter for ScanReport.
		report, err := c.GetScanReport(resp.ID, api.MimeTypeSecurityVulnerabilityReport.String(), "")
		require.NoError(t, err)

		assert.Equal(t, artifact, report.Artifact)
		assertTrivyScanner(t, report.Scanner)
		// TODO Adding asserts on CVEs is tricky as we do not have any control over upstream vulnerabilities database used by Trivy.
		for _, v := range report.Vulnerabilities {
			t.Logf("ID %s, Package: %s, Version: %s, Severity: %s", v.ID, v.Pkg, v.Version, v.Severity)
		}
	})

	t.Run("scan image for SBOM", func(t *testing.T) {
		c := scanner.NewClient(adapterURL)
		// 1. Send ScanRequest to Scanner Adapter.
		resp, err := c.RequestScan(harbor.ScanRequest{
			Registry: harbor.Registry{
				URL:           registryInternalURL,
				Authorization: config.GetBasicAuthorization(),
			},
			Artifact: artifact,
			Capabilities: []harbor.Capability{
				{
					Type: harbor.CapabilityTypeSBOM,
					ProducesMIMETypes: []api.MIMEType{
						api.MimeTypeSecuritySBOMReport,
					},
					Parameters: &harbor.CapabilityAttributes{
						SBOMMediaTypes: []api.MediaType{
							api.MediaTypeSPDX,
						},
					},
				},
			},
		})
		require.NoError(t, err)

		// 2. Poll Scanner Adapter for ScanReport.
		report, err := c.GetScanReport(resp.ID, api.MimeTypeSecuritySBOMReport.String(), string(api.MediaTypeSPDX))
		require.NoError(t, err)

		assert.Equal(t, artifact, report.Artifact)
		assertTrivyScanner(t, report.Scanner)
		assert.Equal(t, api.MediaTypeSPDX, report.MediaType)
		assert.NotEmpty(t, report.SBOM)
	})

	// An unpatched Trivy skips hard links and finds neither the OS nor the package.
	t.Run("find OS packages behind hard links", func(t *testing.T) {
		img, err := docker.HardLinkImage()
		require.NoError(t, err)
		hardLinkDigest, err := docker.PushImage(img, "hardlinks:test", config)
		require.NoError(t, err)

		c := scanner.NewClient(adapterURL)
		resp, err := c.RequestScan(harbor.ScanRequest{
			Registry: harbor.Registry{
				URL:           registryInternalURL,
				Authorization: config.GetBasicAuthorization(),
			},
			Artifact: harbor.Artifact{Repository: "hardlinks", Digest: hardLinkDigest.String()},
			Capabilities: []harbor.Capability{
				{
					Type:              harbor.CapabilityTypeSBOM,
					ProducesMIMETypes: []api.MIMEType{api.MimeTypeSecuritySBOMReport},
					Parameters: &harbor.CapabilityAttributes{
						SBOMMediaTypes: []api.MediaType{api.MediaTypeSPDX},
					},
				},
			},
		})
		require.NoError(t, err)
		report, err := c.GetScanReport(resp.ID, api.MimeTypeSecuritySBOMReport.String(), string(api.MediaTypeSPDX))
		require.NoError(t, err)

		data, err := json.Marshal(report.SBOM)
		require.NoError(t, err)
		var sbom struct {
			Packages []struct {
				Name    string `json:"name"`
				Version string `json:"versionInfo"`
			} `json:"packages"`
		}
		require.NoError(t, json.Unmarshal(data, &sbom))
		var got []string
		for _, p := range sbom.Packages {
			got = append(got, p.Name+" "+p.Version)
		}
		assert.Contains(t, got, "debian 12.4")
		assert.Contains(t, got, "foo 1.2.3-1")
	})

	if t.Failed() {
		time.Sleep(15 * time.Second)
	}
}

func GetRegistryExternalURL(registry tc.Container, exposedPort string) (*url.URL, error) {
	port, err := registry.MappedPort(context.TODO(), exposedPort)
	if err != nil {
		return nil, err
	}
	return url.Parse(fmt.Sprintf("https://localhost:%d", port.Num()))
}

func GetAdapterURL(adapter tc.Container, exposedPort string) (string, error) {
	port, err := adapter.MappedPort(context.TODO(), exposedPort)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("http://localhost:%d", port.Num()), nil
}
