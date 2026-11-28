package pipeline

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	clusterService "github.com/devtron-labs/devtron/pkg/cluster"
	"github.com/devtron-labs/devtron/pkg/k8s"
	"github.com/devtron-labs/devtron/pkg/pipeline/bean"
	"go.uber.org/zap"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

type SecretSearchService interface {
	SearchClusterSecrets(clusterId int, namespace string, searchQuery string) ([]*bean.SecretSearchResult, error)
	RevealSecretValue(request *bean.SecretRevealRequest) (*bean.SecretRevealResponse, error)
}

type SecretSearchServiceImpl struct {
	logger           *zap.SugaredLogger
	clusterService   clusterService.ClusterService
	k8sCommonService k8s.K8sCommonService
}

func NewSecretSearchServiceImpl(logger *zap.SugaredLogger, clusterService clusterService.ClusterService, k8sCommonService k8s.K8sCommonService) *SecretSearchServiceImpl {
	return &SecretSearchServiceImpl{
		logger:           logger,
		clusterService:   clusterService,
		k8sCommonService: k8sCommonService,
	}
}

func (impl *SecretSearchServiceImpl) SearchClusterSecrets(clusterId int, namespace string, searchQuery string) ([]*bean.SecretSearchResult, error) {
	if clusterId <= 0 {
		return nil, fmt.Errorf("clusterId is required")
	}
	query := strings.ToLower(strings.TrimSpace(searchQuery))
	if query == "" {
		return nil, fmt.Errorf("search query is required")
	}

	cluster, err := impl.clusterService.FindById(clusterId)
	if err != nil {
		return nil, err
	}
	if cluster == nil || !cluster.Active || cluster.IsVirtualCluster || cluster.ErrorInConnecting != "" {
		return nil, fmt.Errorf("cluster %d is not reachable for secret search", clusterId)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	_, v1Client, err := impl.k8sCommonService.GetCoreClientByClusterId(clusterId)
	if err != nil {
		return nil, err
	}
	secretList, err := v1Client.Secrets(normalizeSecretSearchNamespace(namespace)).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, err
	}

	var results []*bean.SecretSearchResult
	for i := range secretList.Items {
		secret := &secretList.Items[i]
		nameHit := strings.Contains(strings.ToLower(secret.Name), query)
		keys := matchSecretData(secret.Data, secret.Name, query)
		if !nameHit && len(keys) == 0 {
			continue
		}
		results = append(results, &bean.SecretSearchResult{
			Name:        secret.Name,
			ClusterId:   clusterId,
			ClusterName: cluster.ClusterName,
			Namespace:   secret.Namespace,
			MatchedKeys: keys,
		})
	}
	sort.Slice(results, func(i, j int) bool {
		if results[i].Namespace != results[j].Namespace {
			return results[i].Namespace < results[j].Namespace
		}
		return results[i].Name < results[j].Name
	})
	return results, nil
}

func (impl *SecretSearchServiceImpl) RevealSecretValue(request *bean.SecretRevealRequest) (*bean.SecretRevealResponse, error) {
	if request == nil || request.ClusterId <= 0 || request.Namespace == "" || request.Name == "" || request.Key == "" {
		return nil, fmt.Errorf("clusterId, namespace, secret name and key are required")
	}

	impl.logger.Infow("cluster secret value reveal requested",
		"userId", request.UserId,
		"clusterId", request.ClusterId,
		"namespace", request.Namespace,
		"secretName", request.Name,
		"secretKey", request.Key,
	)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	_, v1Client, err := impl.k8sCommonService.GetCoreClientByClusterId(request.ClusterId)
	if err != nil {
		return nil, err
	}
	secret, err := v1Client.Secrets(request.Namespace).Get(ctx, request.Name, metav1.GetOptions{})
	if err != nil {
		return nil, err
	}
	value, ok := secret.Data[request.Key]
	if !ok {
		return nil, fmt.Errorf("secret key %q not found", request.Key)
	}
	return &bean.SecretRevealResponse{Key: request.Key, Value: string(value)}, nil
}

func matchSecretData(secretData map[string][]byte, secretName, query string) []string {
	if query == "" {
		return nil
	}
	nameHit := strings.Contains(strings.ToLower(secretName), query)
	var keys []string
	for key, raw := range secretData {
		if nameHit || strings.Contains(strings.ToLower(key), query) || strings.Contains(strings.ToLower(string(raw)), query) {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	return keys
}

func normalizeSecretSearchNamespace(namespace string) string {
	if namespace == "" || strings.EqualFold(namespace, "all") {
		return ""
	}
	return namespace
}
