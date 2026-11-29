package dockerRegistry

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestNormalizeOCIChartRepository(t *testing.T) {
	testCases := []struct {
		name           string
		repositoryName string
		registryURL    string
		expected       string
	}{
		{
			name:           "relative chart path remains unchanged",
			repositoryName: "nginx/charts/nginx-ingress",
			registryURL:    "ghcr.io",
			expected:       "nginx/charts/nginx-ingress",
		},
		{
			name:           "full oci reference is normalized against host registry",
			repositoryName: "oci://ghcr.io/nginx/charts/nginx-ingress",
			registryURL:    "ghcr.io",
			expected:       "nginx/charts/nginx-ingress",
		},
		{
			name:           "full https reference is normalized against host registry",
			repositoryName: "https://ghcr.io/dragonflydb/dragonfly/helm/dragonfly",
			registryURL:    "ghcr.io",
			expected:       "dragonflydb/dragonfly/helm/dragonfly",
		},
		{
			name:           "full oci reference is normalized against registry path",
			repositoryName: "oci://ghcr.io/nginx/charts/nginx-ingress",
			registryURL:    "ghcr.io/nginx/charts",
			expected:       "nginx-ingress",
		},
		{
			name:           "scheme and slashes are trimmed from registry url",
			repositoryName: "oci://ghcr.io/quenchworks/charts/cockroachdb",
			registryURL:    "oci://ghcr.io/",
			expected:       "quenchworks/charts/cockroachdb",
		},
		{
			name:           "same repository and registry becomes empty",
			repositoryName: "ghcr.io/nginx/charts",
			registryURL:    "ghcr.io/nginx/charts",
			expected:       "",
		},
		{
			name:           "unrelated registry host remains unchanged",
			repositoryName: "oci://example.com/nginx/charts/nginx-ingress",
			registryURL:    "ghcr.io",
			expected:       "example.com/nginx/charts/nginx-ingress",
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			assert.Equal(t, testCase.expected, NormalizeOCIChartRepository(testCase.repositoryName, testCase.registryURL))
		})
	}
}

func TestNormalizeOCIRegistryURL(t *testing.T) {
	assert.Equal(t, "ghcr.io", NormalizeOCIRegistryURL(" oci://ghcr.io/ "))
	assert.Equal(t, "ghcr.io/nginx/charts", NormalizeOCIRegistryURL("https://ghcr.io/nginx/charts/"))
}
