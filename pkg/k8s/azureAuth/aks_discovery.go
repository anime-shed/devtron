/*
 * Copyright (c) 2024. Devtron Inc.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package azureAuth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"go.uber.org/zap"
	"sigs.k8s.io/yaml"
)

const (
	defaultArmBaseURL     = "https://management.azure.com"
	armSubscriptionsVer   = "2022-12-01"
	armAksApiVer          = "2024-09-01"
	armHttpTimeout        = 30 * time.Second
)

type AzureSubscriptionDto struct {
	SubscriptionId string `json:"subscriptionId"`
	DisplayName    string `json:"displayName"`
	State          string `json:"state"`
}

type AzureSubscriptionsResponseDto struct {
	Subscriptions      []AzureSubscriptionDto `json:"subscriptions"`
	IdentityConfigured bool                   `json:"identityConfigured"`
	DefaultClientId    string                 `json:"defaultClientId,omitempty"`
	DefaultTenantId    string                 `json:"defaultTenantId,omitempty"`
}

type DiscoveredAKSClusterDto struct {
	SubscriptionId            string `json:"subscriptionId"`
	SubscriptionName          string `json:"subscriptionName"`
	ResourceGroup             string `json:"resourceGroup"`
	Name                      string `json:"name"`
	Location                  string `json:"location"`
	Fqdn                      string `json:"fqdn"`
	ServerUrl                 string `json:"serverUrl"`
	KubernetesVersion         string `json:"kubernetesVersion"`
	ProvisioningState         string `json:"provisioningState"`
	PowerState                string `json:"powerState"`
	AadEnabled                bool   `json:"aadEnabled"`
	AzureRbacEnabled          bool   `json:"azureRbacEnabled"`
	DisableLocalAccounts      bool   `json:"disableLocalAccounts"`
	WorkloadIdentityReady     bool   `json:"workloadIdentityReady"`
	ExistingClusterId         int    `json:"existingClusterId,omitempty"`
	ExistingClusterName       string `json:"existingClusterName,omitempty"`
	ExistingAuthType          string `json:"existingAuthType,omitempty"`
	ExistingErrorInConnecting string `json:"existingErrorInConnecting,omitempty"`
}

type AKSEndpointInfo struct {
	ServerUrl string
	CAData    string // base64-encoded PEM CA certificate (as stored in kubeconfig certificate-authority-data)
}

type AKSDiscoveryClient struct {
	logger     *zap.SugaredLogger
	provider   *TokenProvider
	httpClient *http.Client
	armBaseURL string
}

func NewAKSDiscoveryClient(logger *zap.SugaredLogger, provider *TokenProvider) *AKSDiscoveryClient {
	if logger == nil {
		logger = zap.NewNop().Sugar()
	}
	if provider == nil {
		provider = DefaultTokenProvider(logger)
	}
	return &AKSDiscoveryClient{
		logger:     logger,
		provider:   provider,
		httpClient: &http.Client{Timeout: armHttpTimeout},
		armBaseURL: defaultArmBaseURL,
	}
}

func normalizeAuthConfigForARM(authType, clientID, tenantID string) AzureAuthConfig {
	at := strings.TrimSpace(authType)
	if !IsAzureAuthType(at) {
		at = AuthTypeWorkloadIdentity
	}
	return AzureAuthConfig{
		AuthType: at,
		ClientID: strings.TrimSpace(clientID),
		TenantID: strings.TrimSpace(tenantID),
		Scope:    ArmManagementScope,
	}
}

func (c *AKSDiscoveryClient) doARMRequest(ctx context.Context, method, reqURL string, authCfg AzureAuthConfig) ([]byte, error) {
	token, err := c.provider.GetToken(ctx, authCfg)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, method, reqURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 10<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("azure ARM %s %s returned HTTP %d: %s", method, reqURL, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return body, nil
}

// ListSubscriptions lists all enabled Azure subscriptions visible to the configured Azure identity.
func (c *AKSDiscoveryClient) ListSubscriptions(ctx context.Context, authType, clientID, tenantID string) (*AzureSubscriptionsResponseDto, error) {
	authCfg := normalizeAuthConfigForARM(authType, clientID, tenantID)
	respDto := &AzureSubscriptionsResponseDto{
		Subscriptions:      make([]AzureSubscriptionDto, 0),
		IdentityConfigured: os.Getenv("AZURE_CLIENT_ID") != "" || os.Getenv("AZURE_FEDERATED_TOKEN_FILE") != "",
		DefaultClientId:    os.Getenv("AZURE_CLIENT_ID"),
		DefaultTenantId:    os.Getenv("AZURE_TENANT_ID"),
	}

	nextURL := fmt.Sprintf("%s/subscriptions?api-version=%s", strings.TrimRight(c.armBaseURL, "/"), armSubscriptionsVer)
	for nextURL != "" {
		body, err := c.doARMRequest(ctx, http.MethodGet, nextURL, authCfg)
		if err != nil {
			return nil, err
		}
		var page struct {
			Value    []AzureSubscriptionDto `json:"value"`
			NextLink string                 `json:"nextLink"`
		}
		if err := json.Unmarshal(body, &page); err != nil {
			return nil, fmt.Errorf("failed to parse Azure subscriptions response: %w", err)
		}
		for _, sub := range page.Value {
			if strings.EqualFold(sub.State, "Enabled") || sub.State == "" {
				respDto.Subscriptions = append(respDto.Subscriptions, sub)
			}
		}
		nextURL = page.NextLink
	}
	sort.Slice(respDto.Subscriptions, func(i, j int) bool {
		return strings.ToLower(respDto.Subscriptions[i].DisplayName) < strings.ToLower(respDto.Subscriptions[j].DisplayName)
	})
	respDto.IdentityConfigured = respDto.IdentityConfigured || len(respDto.Subscriptions) > 0
	return respDto, nil
}

// DiscoverAKSClusters lists AKS clusters in subscriptionId, or across all accessible subscriptions when subscriptionId is empty.
func (c *AKSDiscoveryClient) DiscoverAKSClusters(ctx context.Context, subscriptionId, authType, clientID, tenantID string) ([]DiscoveredAKSClusterDto, error) {
	authCfg := normalizeAuthConfigForARM(authType, clientID, tenantID)

	var subs []AzureSubscriptionDto
	if strings.TrimSpace(subscriptionId) != "" {
		subs = []AzureSubscriptionDto{{SubscriptionId: strings.TrimSpace(subscriptionId)}}
	} else {
		subResp, err := c.ListSubscriptions(ctx, authType, clientID, tenantID)
		if err != nil {
			return nil, err
		}
		subs = subResp.Subscriptions
	}

	var (
		mu       sync.Mutex
		wg       sync.WaitGroup
		results  = make([]DiscoveredAKSClusterDto, 0)
		firstErr error
	)

	for _, sub := range subs {
		sub := sub
		wg.Add(1)
		go func() {
			defer wg.Done()
			clusters, err := c.listManagedClustersInSubscription(ctx, sub, authCfg)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				c.logger.Warnw("failed to list AKS clusters in subscription", "subscriptionId", sub.SubscriptionId, "err", err)
				if firstErr == nil {
					firstErr = err
				}
				return
			}
			results = append(results, clusters...)
		}()
	}
	wg.Wait()

	if len(results) == 0 && firstErr != nil {
		return nil, firstErr
	}

	sort.Slice(results, func(i, j int) bool {
		if results[i].SubscriptionName != results[j].SubscriptionName {
			return strings.ToLower(results[i].SubscriptionName) < strings.ToLower(results[j].SubscriptionName)
		}
		return strings.ToLower(results[i].Name) < strings.ToLower(results[j].Name)
	})
	return results, nil
}

func (c *AKSDiscoveryClient) listManagedClustersInSubscription(ctx context.Context, sub AzureSubscriptionDto, authCfg AzureAuthConfig) ([]DiscoveredAKSClusterDto, error) {
	clusters := make([]DiscoveredAKSClusterDto, 0)
	nextURL := fmt.Sprintf("%s/subscriptions/%s/providers/Microsoft.ContainerService/managedClusters?api-version=%s",
		strings.TrimRight(c.armBaseURL, "/"), url.PathEscape(sub.SubscriptionId), armAksApiVer)

	for nextURL != "" {
		body, err := c.doARMRequest(ctx, http.MethodGet, nextURL, authCfg)
		if err != nil {
			return nil, err
		}
		var page struct {
			Value []struct {
				ID         string `json:"id"`
				Name       string `json:"name"`
				Location   string `json:"location"`
				Properties struct {
					Fqdn                 string `json:"fqdn"`
					PrivateFqdn          string `json:"privateFQDN"`
					KubernetesVersion    string `json:"kubernetesVersion"`
					ProvisioningState    string `json:"provisioningState"`
					DisableLocalAccounts bool   `json:"disableLocalAccounts"`
					PowerState           *struct {
						Code string `json:"code"`
					} `json:"powerState"`
					AadProfile *struct {
						Managed         bool `json:"managed"`
						EnableAzureRBAC bool `json:"enableAzureRBAC"`
					} `json:"aadProfile"`
				} `json:"properties"`
			} `json:"value"`
			NextLink string `json:"nextLink"`
		}
		if err := json.Unmarshal(body, &page); err != nil {
			return nil, fmt.Errorf("failed to parse AKS managedClusters response: %w", err)
		}

		for _, item := range page.Value {
			fqdn := strings.TrimSpace(item.Properties.Fqdn)
			if fqdn == "" {
				fqdn = strings.TrimSpace(item.Properties.PrivateFqdn)
			}
			serverUrl := ""
			if fqdn != "" {
				serverUrl = fmt.Sprintf("https://%s:443", fqdn)
			}
			aadEnabled := item.Properties.AadProfile != nil && item.Properties.AadProfile.Managed
			azureRbac := item.Properties.AadProfile != nil && item.Properties.AadProfile.EnableAzureRBAC
			powerState := ""
			if item.Properties.PowerState != nil {
				powerState = item.Properties.PowerState.Code
			}
			clusters = append(clusters, DiscoveredAKSClusterDto{
				SubscriptionId:        sub.SubscriptionId,
				SubscriptionName:      sub.DisplayName,
				ResourceGroup:         parseResourceGroupFromArmID(item.ID),
				Name:                  item.Name,
				Location:              item.Location,
				Fqdn:                  fqdn,
				ServerUrl:             serverUrl,
				KubernetesVersion:     item.Properties.KubernetesVersion,
				ProvisioningState:     item.Properties.ProvisioningState,
				PowerState:            powerState,
				AadEnabled:            aadEnabled,
				AzureRbacEnabled:      azureRbac,
				DisableLocalAccounts:  item.Properties.DisableLocalAccounts,
				WorkloadIdentityReady: aadEnabled && azureRbac,
			})
		}
		nextURL = page.NextLink
	}
	return clusters, nil
}

// GetAKSClusterEndpointInfo fetches the cluster API server URL and CA certificate via ARM listClusterUserCredential
// without persisting any user credentials.
func (c *AKSDiscoveryClient) GetAKSClusterEndpointInfo(ctx context.Context, subscriptionId, resourceGroup, clusterName, authType, clientID, tenantID string) (*AKSEndpointInfo, error) {
	authCfg := normalizeAuthConfigForARM(authType, clientID, tenantID)
	endpointURL := fmt.Sprintf("%s/subscriptions/%s/resourceGroups/%s/providers/Microsoft.ContainerService/managedClusters/%s/listClusterUserCredential?api-version=%s",
		strings.TrimRight(c.armBaseURL, "/"),
		url.PathEscape(strings.TrimSpace(subscriptionId)),
		url.PathEscape(strings.TrimSpace(resourceGroup)),
		url.PathEscape(strings.TrimSpace(clusterName)),
		armAksApiVer,
	)

	body, err := c.doARMRequest(ctx, http.MethodPost, endpointURL, authCfg)
	if err != nil {
		return nil, err
	}
	var credResp struct {
		Kubeconfigs []struct {
			Name  string `json:"name"`
			Value string `json:"value"` // base64-encoded kubeconfig YAML
		} `json:"kubeconfigs"`
	}
	if err := json.Unmarshal(body, &credResp); err != nil {
		return nil, fmt.Errorf("failed to parse listClusterUserCredential response: %w", err)
	}
	if len(credResp.Kubeconfigs) == 0 {
		return nil, fmt.Errorf("no user kubeconfig returned by Azure ARM for cluster %s/%s", resourceGroup, clusterName)
	}
	kubeconfigYAML, err := base64.StdEncoding.DecodeString(credResp.Kubeconfigs[0].Value)
	if err != nil {
		return nil, fmt.Errorf("failed to decode base64 kubeconfig from Azure ARM: %w", err)
	}
	return parseEndpointInfoFromKubeconfig(kubeconfigYAML)
}

func parseEndpointInfoFromKubeconfig(kubeconfigYAML []byte) (*AKSEndpointInfo, error) {
	var parsed struct {
		Clusters []struct {
			Name    string `json:"name"`
			Cluster struct {
				Server                   string `json:"server"`
				CertificateAuthorityData string `json:"certificate-authority-data"`
			} `json:"cluster"`
		} `json:"clusters"`
	}
	if err := yaml.Unmarshal(kubeconfigYAML, &parsed); err != nil {
		return nil, fmt.Errorf("failed to parse kubeconfig YAML from Azure ARM: %w", err)
	}
	if len(parsed.Clusters) == 0 || strings.TrimSpace(parsed.Clusters[0].Cluster.Server) == "" {
		return nil, fmt.Errorf("kubeconfig returned by Azure ARM does not contain a cluster server URL")
	}
	return &AKSEndpointInfo{
		ServerUrl: strings.TrimRight(strings.TrimSpace(parsed.Clusters[0].Cluster.Server), "/"),
		CAData:    strings.TrimSpace(parsed.Clusters[0].Cluster.CertificateAuthorityData),
	}, nil
}

func parseResourceGroupFromArmID(armID string) string {
	parts := strings.Split(armID, "/")
	for i := 0; i < len(parts)-1; i++ {
		if strings.EqualFold(parts[i], "resourceGroups") {
			return parts[i+1]
		}
	}
	return ""
}
