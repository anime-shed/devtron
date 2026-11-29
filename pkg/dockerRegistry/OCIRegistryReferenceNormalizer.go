package dockerRegistry

import "strings"

const ociScheme = "oci://"

func normalizeOCIReference(reference string) string {
	normalizedReference := strings.TrimSpace(reference)
	for _, scheme := range []string{ociScheme, "https://", "http://"} {
		if strings.HasPrefix(strings.ToLower(normalizedReference), scheme) {
			normalizedReference = normalizedReference[len(scheme):]
			break
		}
	}
	return strings.Trim(normalizedReference, "/")
}

func NormalizeOCIRegistryURL(registryURL string) string {
	return normalizeOCIReference(registryURL)
}

func NormalizeOCIChartRepository(repositoryName, registryURL string) string {
	normalizedRepository := normalizeOCIReference(repositoryName)
	normalizedRegistryURL := NormalizeOCIRegistryURL(registryURL)
	if normalizedRegistryURL == "" {
		return normalizedRepository
	}
	if normalizedRepository == normalizedRegistryURL {
		return ""
	}
	registryPrefix := normalizedRegistryURL + "/"
	if strings.HasPrefix(normalizedRepository, registryPrefix) {
		return strings.TrimPrefix(normalizedRepository, registryPrefix)
	}
	return normalizedRepository
}
