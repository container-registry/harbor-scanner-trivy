package scan

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	testifymock "github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"golang.org/x/xerrors"

	"github.com/container-registry/harbor-scanner-trivy/pkg/harbor"
	"github.com/container-registry/harbor-scanner-trivy/pkg/http/api"
	"github.com/container-registry/harbor-scanner-trivy/pkg/job"
	"github.com/container-registry/harbor-scanner-trivy/pkg/mock"
	"github.com/container-registry/harbor-scanner-trivy/pkg/trivy"
)

func TestStorageInterruptionLeavesScanRecoverable(t *testing.T) {
	for _, stage := range []string{"pending", "report", "finished"} {
		t.Run(stage, func(t *testing.T) {
			ctx := context.Background()
			key := job.ScanJobKey{ID: "retry", MIMEType: api.MimeTypeSecurityVulnerabilityReport}
			s := mock.NewStore()
			w := trivy.NewMockWrapper()
			transformer := mock.NewTransformer()
			outage := fmt.Errorf("temporary store outage")
			var pendingErr, reportErr, finishedErr error
			switch stage {
			case "pending":
				pendingErr = outage
			case "report":
				reportErr = outage
			case "finished":
				finishedErr = outage
			}
			s.On("UpdateStatus", ctx, key, job.Pending, []string(nil)).Return(pendingErr).Once()
			if stage != "pending" {
				w.On("Scan", testifymock.Anything, testifymock.Anything, testifymock.Anything).Return(trivy.Report{}, nil).Once()
				transformer.On("Transform", testifymock.Anything, testifymock.Anything, testifymock.Anything).Return(harbor.ScanReport{}).Once()
				s.On("UpdateReport", ctx, key, harbor.ScanReport{}).Return(reportErr).Once()
				if stage == "finished" {
					s.On("UpdateStatus", ctx, key, job.Finished, []string(nil)).Return(finishedErr).Once()
				}
			}
			req := &harbor.ScanRequest{Registry: harbor.Registry{URL: "https://registry.example.com"}, Artifact: harbor.Artifact{Repository: "alpine", Digest: "sha256:123"}}
			err := NewController(s, w, transformer).Scan(ctx, key, req)
			require.ErrorContains(t, err, outage.Error())
			require.ErrorIs(t, err, outage)
			s.AssertExpectations(t)
			w.AssertExpectations(t)
			transformer.AssertExpectations(t)
		})
	}
}

var capabilities = []harbor.Capability{
	{
		Type: harbor.CapabilityTypeVulnerability,
		ProducesMIMETypes: []api.MIMEType{
			api.MimeTypeSecurityVulnerabilityReport,
		},
	},
}

func TestController_Scan(t *testing.T) {
	ctx := context.Background()
	artifact := harbor.Artifact{
		Repository: "library/mongo",
		Digest:     "sha256:917f5b7f4bef1b35ee90f03033f33a81002511c1e0767fd44276d4bd9cd2fa8e",
	}
	jobKey := job.ScanJobKey{
		ID:       "job:123",
		MIMEType: api.MimeTypeSecurityVulnerabilityReport,
	}
	trivyReport := trivy.Report{}
	harborReport := harbor.ScanReport{}

	testCases := []struct {
		name string

		scanJobKey             job.ScanJobKey
		scanRequest            harbor.ScanRequest
		storeExpectation       []*mock.Expectation
		wrapperExpectation     *mock.Expectation
		transformerExpectation *mock.Expectation

		expectedError error
	}{
		{
			name:       fmt.Sprintf("Should update job status to %s when everything is fine", job.Finished.String()),
			scanJobKey: jobKey,
			scanRequest: harbor.ScanRequest{
				Registry: harbor.Registry{
					URL:           "https://core.harbor.domain",
					Authorization: "Basic dXNlcjpwYXNzd29yZA==", // user:password
				},
				Artifact:     artifact,
				Capabilities: capabilities,
			},
			storeExpectation: []*mock.Expectation{
				{
					Method: "UpdateStatus",
					Args: []interface{}{
						ctx,
						jobKey,
						job.Pending,
						[]string(nil),
					},
					ReturnArgs: []interface{}{nil},
				},
				{
					Method: "UpdateReport",
					Args: []interface{}{
						ctx,
						jobKey,
						harborReport,
					},
					ReturnArgs: []interface{}{nil},
				},
				{
					Method: "UpdateStatus",
					Args: []interface{}{
						ctx,
						jobKey,
						job.Finished,
						[]string(nil),
					},
					ReturnArgs: []interface{}{nil},
				},
			},
			wrapperExpectation: &mock.Expectation{
				Method: "Scan",
				Args: []interface{}{
					ctx,
					trivy.ImageRef{
						Name: "core.harbor.domain:443/library/mongo@sha256:917f5b7f4bef1b35ee90f03033f33a81002511c1e0767fd44276d4bd9cd2fa8e",
						Auth: trivy.BasicAuth{
							Username: "user",
							Password: "password",
						},
						NonSSL: false,
					},
					trivy.ScanOption{Format: "json"},
				},
				ReturnArgs: []interface{}{
					trivyReport,
					nil,
				},
			},
			transformerExpectation: &mock.Expectation{
				Method: "Transform",
				Args: []interface{}{
					api.MediaType(""),
					harbor.ScanRequest{
						Registry: harbor.Registry{
							URL:           "https://core.harbor.domain",
							Authorization: "Basic dXNlcjpwYXNzd29yZA==", // user:password
						},
						Artifact:     artifact,
						Capabilities: capabilities,
					},
					trivyReport,
				},
				ReturnArgs: []interface{}{
					harborReport,
				},
			},
		},
		{
			name:       fmt.Sprintf("Should update job status to %s when Trivy wrapper fails", job.Failed.String()),
			scanJobKey: jobKey,
			scanRequest: harbor.ScanRequest{
				Registry: harbor.Registry{
					URL:           "https://core.harbor.domain",
					Authorization: "Basic dXNlcjpwYXNzd29yZA==", // user:password
				},
				Artifact: artifact,
				Capabilities: []harbor.Capability{
					{
						Type: harbor.CapabilityTypeVulnerability,
					},
				},
			},
			storeExpectation: []*mock.Expectation{
				{
					Method: "UpdateStatus",
					Args: []interface{}{
						ctx,
						jobKey,
						job.Pending,
						[]string(nil),
					},
					ReturnArgs: []interface{}{nil},
				},
				{
					Method: "UpdateStatus",
					Args: []interface{}{
						ctx,
						jobKey,
						job.Failed,
						[]string{"running trivy wrapper: out of memory"},
					},
					ReturnArgs: []interface{}{nil},
				},
			},
			wrapperExpectation: &mock.Expectation{
				Method: "Scan",
				Args: []interface{}{
					ctx,
					trivy.ImageRef{
						Name: "core.harbor.domain:443/library/mongo@sha256:917f5b7f4bef1b35ee90f03033f33a81002511c1e0767fd44276d4bd9cd2fa8e",
						Auth: trivy.BasicAuth{
							Username: "user",
							Password: "password",
						},
						NonSSL: false,
					},
					trivy.ScanOption{Format: "json"},
				},
				ReturnArgs: []interface{}{
					trivy.Report{},
					xerrors.New("out of memory"),
				},
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			store := mock.NewStore()
			wrapper := trivy.NewMockWrapper()
			transformer := mock.NewTransformer()

			mock.ApplyExpectations(t, store, tc.storeExpectation...)
			mock.ApplyExpectations(t, wrapper, tc.wrapperExpectation)
			mock.ApplyExpectations(t, transformer, tc.transformerExpectation)

			err := NewController(store, wrapper, transformer).Scan(ctx, tc.scanJobKey, &tc.scanRequest)
			assert.Equal(t, tc.expectedError, err)

			store.AssertExpectations(t)
			wrapper.AssertExpectations(t)
			transformer.AssertExpectations(t)
		})
	}
}

func TestController_ScanNativeRPMPackage(t *testing.T) {
	ctx := context.Background()
	nativeMIME := api.MimeTypeHarborRPMPackageV1.String()
	artifact := harbor.Artifact{
		Repository: "library/team/tree",
		Digest:     "sha256:917f5b7f4bef1b35ee90f03033f33a81002511c1e0767fd44276d4bd9cd2fa8e",
		MimeType:   nativeMIME,
	}
	request := harbor.ScanRequest{
		Registry: harbor.Registry{URL: "https://core.harbor.domain"},
		Artifact: artifact,
		Capabilities: []harbor.Capability{
			{
				Type: harbor.CapabilityTypeSBOM,
				ProducesMIMETypes: []api.MIMEType{
					api.MimeTypeSecuritySBOMReport,
				},
				Parameters: &harbor.CapabilityAttributes{
					SBOMMediaTypes: []api.MediaType{api.MediaTypeSPDX},
				},
			},
		},
	}
	key := job.ScanJobKey{
		ID:        "job:rpm",
		MIMEType:  api.MimeTypeSecuritySBOMReport,
		MediaType: api.MediaTypeSPDX,
	}
	trivyReport := trivy.Report{SBOM: map[string]any{"packages": []any{}}}
	harborReport := harbor.ScanReport{
		Artifact:  artifact,
		MediaType: api.MediaTypeSPDX,
		SBOM:      trivyReport.SBOM,
	}

	store := mock.NewStore()
	store.On("UpdateStatus", ctx, key, job.Pending, []string(nil)).Return(nil).Once()
	store.On("UpdateReport", ctx, key, harborReport).Return(nil).Once()
	store.On("UpdateStatus", ctx, key, job.Finished, []string(nil)).Return(nil).Once()

	wrapper := trivy.NewMockWrapper()
	wrapper.On("Scan", ctx, trivy.ImageRef{
		Name:   "core.harbor.domain:443/library/team/tree@sha256:917f5b7f4bef1b35ee90f03033f33a81002511c1e0767fd44276d4bd9cd2fa8e",
		Auth:   trivy.NoAuth{},
		NonSSL: false,
	}, trivy.ScanOption{
		Format:           trivy.FormatSPDX,
		ArtifactMIMEType: nativeMIME,
	}).Return(trivyReport, nil).Once()

	transformer := mock.NewTransformer()
	transformer.On("Transform", api.MediaTypeSPDX, request, trivyReport).Return(harborReport).Once()

	require.NoError(t, NewController(store, wrapper, transformer).Scan(ctx, key, &request))
	store.AssertExpectations(t)
	wrapper.AssertExpectations(t)
	transformer.AssertExpectations(t)
}

func TestController_RejectsNativeRPMVulnerabilityJob(t *testing.T) {
	ctx := context.Background()
	nativeMIME := api.MimeTypeHarborRPMPackageV1.String()
	request := harbor.ScanRequest{
		Registry: harbor.Registry{URL: "https://core.harbor.domain"},
		Artifact: harbor.Artifact{
			Repository: "library/team/tree",
			Digest:     "sha256:917f5b7f4bef1b35ee90f03033f33a81002511c1e0767fd44276d4bd9cd2fa8e",
			MimeType:   nativeMIME,
		},
	}
	key := job.ScanJobKey{ID: "job:rpm", MIMEType: api.MimeTypeSecurityVulnerabilityReport}
	store := mock.NewStore()
	store.On("UpdateStatus", ctx, key, job.Pending, []string(nil)).Return(nil).Once()
	store.On("UpdateStatus", ctx, key, job.Failed,
		[]string{"native RPM package artifacts support only SBOM reports"}).Return(nil).Once()
	wrapper := trivy.NewMockWrapper()
	transformer := mock.NewTransformer()

	require.NoError(t, NewController(store, wrapper, transformer).Scan(ctx, key, &request))
	store.AssertExpectations(t)
	wrapper.AssertNotCalled(t, "Scan", testifymock.Anything, testifymock.Anything, testifymock.Anything)
	transformer.AssertNotCalled(t, "Transform", testifymock.Anything, testifymock.Anything, testifymock.Anything)
}

func TestController_ScanNativeAPKPackage(t *testing.T) {
	ctx := context.Background()
	nativeMIME := api.MimeTypeHarborAPKPackageV1.String()
	artifact := harbor.Artifact{
		Repository: "library/team/tree",
		Digest:     "sha256:917f5b7f4bef1b35ee90f03033f33a81002511c1e0767fd44276d4bd9cd2fa8e",
		MimeType:   nativeMIME,
	}
	request := harbor.ScanRequest{
		Registry: harbor.Registry{URL: "https://core.harbor.domain"},
		Artifact: artifact,
		Capabilities: []harbor.Capability{
			{
				Type: harbor.CapabilityTypeSBOM,
				ProducesMIMETypes: []api.MIMEType{
					api.MimeTypeSecuritySBOMReport,
				},
				Parameters: &harbor.CapabilityAttributes{
					SBOMMediaTypes: []api.MediaType{api.MediaTypeCycloneDX},
				},
			},
		},
	}
	key := job.ScanJobKey{
		ID:        "job:apk",
		MIMEType:  api.MimeTypeSecuritySBOMReport,
		MediaType: api.MediaTypeCycloneDX,
	}
	trivyReport := trivy.Report{SBOM: map[string]any{"components": []any{}}}
	harborReport := harbor.ScanReport{
		Artifact:  artifact,
		MediaType: api.MediaTypeCycloneDX,
		SBOM:      trivyReport.SBOM,
	}

	store := mock.NewStore()
	store.On("UpdateStatus", ctx, key, job.Pending, []string(nil)).Return(nil).Once()
	store.On("UpdateReport", ctx, key, harborReport).Return(nil).Once()
	store.On("UpdateStatus", ctx, key, job.Finished, []string(nil)).Return(nil).Once()

	wrapper := trivy.NewMockWrapper()
	wrapper.On("Scan", ctx, trivy.ImageRef{
		Name:   "core.harbor.domain:443/library/team/tree@sha256:917f5b7f4bef1b35ee90f03033f33a81002511c1e0767fd44276d4bd9cd2fa8e",
		Auth:   trivy.NoAuth{},
		NonSSL: false,
	}, trivy.ScanOption{
		Format:           trivy.FormatCycloneDX,
		ArtifactMIMEType: nativeMIME,
	}).Return(trivyReport, nil).Once()

	transformer := mock.NewTransformer()
	transformer.On("Transform", api.MediaTypeCycloneDX, request, trivyReport).Return(harborReport).Once()

	require.NoError(t, NewController(store, wrapper, transformer).Scan(ctx, key, &request))
	store.AssertExpectations(t)
	wrapper.AssertExpectations(t)
	transformer.AssertExpectations(t)
}

func TestController_RejectsNativeAPKVulnerabilityJob(t *testing.T) {
	ctx := context.Background()
	nativeMIME := api.MimeTypeHarborAPKPackageV1.String()
	request := harbor.ScanRequest{
		Registry: harbor.Registry{URL: "https://core.harbor.domain"},
		Artifact: harbor.Artifact{
			Repository: "library/team/tree",
			Digest:     "sha256:917f5b7f4bef1b35ee90f03033f33a81002511c1e0767fd44276d4bd9cd2fa8e",
			MimeType:   nativeMIME,
		},
	}
	key := job.ScanJobKey{ID: "job:apk", MIMEType: api.MimeTypeSecurityVulnerabilityReport}
	store := mock.NewStore()
	store.On("UpdateStatus", ctx, key, job.Pending, []string(nil)).Return(nil).Once()
	store.On("UpdateStatus", ctx, key, job.Failed,
		[]string{"native APK package artifacts support only SBOM reports"}).Return(nil).Once()
	wrapper := trivy.NewMockWrapper()
	transformer := mock.NewTransformer()

	require.NoError(t, NewController(store, wrapper, transformer).Scan(ctx, key, &request))
	store.AssertExpectations(t)
	wrapper.AssertNotCalled(t, "Scan", testifymock.Anything, testifymock.Anything, testifymock.Anything)
	transformer.AssertNotCalled(t, "Transform", testifymock.Anything, testifymock.Anything, testifymock.Anything)
}

func TestController_ToRegistryAuth(t *testing.T) {
	testCases := []struct {
		Name          string
		Authorization string
		ExpectedError string
		ExpectedAuth  trivy.RegistryAuth
	}{
		{
			Name:          "No auth",
			Authorization: "",
			ExpectedAuth:  trivy.NoAuth{},
		},
		{
			Name:          "Basic auth",
			Authorization: "Basic aGFyYm9yOnMzY3JldA==",
			ExpectedAuth: trivy.BasicAuth{
				Username: "harbor",
				Password: "s3cret",
			},
		},
		{
			Name:          "Basic auth with a colon in the password",
			Authorization: "Basic aGFyYm9yOnMzOmNyOmV0", // harbor:s3:cr:et
			ExpectedAuth: trivy.BasicAuth{
				Username: "harbor",
				Password: "s3:cr:et",
			},
		},
		{
			Name:          "Basic auth without a separator",
			Authorization: "Basic aGFyYm9ybm9jb2xvbg==", // harbornocolon
			ExpectedAuth:  nil,
			ExpectedError: "parsing basic auth credentials: expected <username>:<password>",
		},
		{
			Name:          "Bearer auth",
			Authorization: "Bearer someToken",
			ExpectedAuth: trivy.BearerAuth{
				Token: "someToken",
			},
		},
		{
			Name:          "Invalid auth",
			Authorization: "Invalid someToken",
			ExpectedAuth:  nil,
			ExpectedError: "unrecognized authorization type: Invalid",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.Name, func(t *testing.T) {
			c := controller{}

			auth, err := c.ToRegistryAuth(tc.Authorization)
			if tc.ExpectedError != "" {
				assert.EqualError(t, err, tc.ExpectedError)
			} else {
				assert.NoError(t, err)
			}

			assert.Equal(t, tc.ExpectedAuth, auth)
		})
	}
}

func TestRetryableRegistryFailureLeavesScanRecoverable(t *testing.T) {
	for _, category := range []trivy.ScanErrorCategory{trivy.ErrCategoryImageFetch, trivy.ErrCategoryManifest} {
		t.Run(string(category), func(t *testing.T) {
			ctx := context.Background()
			key := job.ScanJobKey{ID: "retry-registry", MIMEType: api.MimeTypeSecurityVulnerabilityReport}
			store := mock.NewStore()
			wrapper := trivy.NewMockWrapper()
			transformer := mock.NewTransformer()
			failure := &trivy.ScanError{Category: category, Retryable: true, Detail: "temporary registry failure"}
			store.On("UpdateStatus", ctx, key, job.Pending, []string(nil)).Return(nil).Once()
			wrapper.On("Scan", testifymock.Anything, testifymock.Anything, testifymock.Anything).Return(trivy.Report{}, failure).Once()
			req := &harbor.ScanRequest{Registry: harbor.Registry{URL: "https://registry.example.com"}, Artifact: harbor.Artifact{Repository: "alpine", Digest: "sha256:123"}}
			require.ErrorIs(t, NewController(store, wrapper, transformer).Scan(ctx, key, req), failure)
			store.AssertExpectations(t)
			wrapper.AssertExpectations(t)
		})
	}
}
