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
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	"github.com/devtron-labs/common-lib/utils/k8s"
	"github.com/devtron-labs/common-lib/utils/k8s/commonBean"
	"go.uber.org/zap"
	"k8s.io/client-go/rest"
)

const (
	AuthTypeKey              = "auth_type"
	AuthTypeWorkloadIdentity = "azure_workload_identity"
	AuthTypeManagedIdentity  = "azure_managed_identity"

	AzureClientIdKey       = "azure_client_id"
	AzureTenantIdKey       = "azure_tenant_id"
	AzureSubscriptionIdKey = "azure_subscription_id"
	AzureResourceGroupKey  = "azure_resource_group"
	AzureClusterNameKey    = "azure_cluster_name"
	AzureTokenScopeKey     = "azure_token_scope"

	// DefaultAKSTokenScope is the well-known Entra ID application ID for Azure Kubernetes Service AAD Server.
	DefaultAKSTokenScope = "6dae42f8-4368-4678-94ff-3960e28e3630/.default"
	ArmManagementScope   = "https://management.azure.com/.default"

	sentinelPrefix      = "devtron-azure-auth:v1:"
	tokenRefreshMargin  = 5 * time.Minute
	tokenRequestTimeout = 15 * time.Second
)

var nonSecretAzureMetadataKeys = []string{
	AuthTypeKey,
	AzureClientIdKey,
	AzureTenantIdKey,
	AzureSubscriptionIdKey,
	AzureResourceGroupKey,
	AzureClusterNameKey,
	AzureTokenScopeKey,
}

// AzureAuthConfig captures the Azure identity parameters for authenticating to an AKS cluster.
type AzureAuthConfig struct {
	AuthType string `json:"authType"`
	ClientID string `json:"clientId,omitempty"`
	TenantID string `json:"tenantId,omitempty"`
	Scope    string `json:"scope,omitempty"`
}

func (c AzureAuthConfig) effectiveScope() string {
	if strings.TrimSpace(c.Scope) != "" {
		return strings.TrimSpace(c.Scope)
	}
	return DefaultAKSTokenScope
}

func (c AzureAuthConfig) credCacheKey() string {
	return c.AuthType + "|" + c.ClientID + "|" + c.TenantID
}

func (c AzureAuthConfig) tokenCacheKey() string {
	return c.credCacheKey() + "|" + c.effectiveScope()
}

// IsAzureAuthType reports whether authType is a supported Azure identity mode.
func IsAzureAuthType(authType string) bool {
	return authType == AuthTypeWorkloadIdentity || authType == AuthTypeManagedIdentity
}

// IsAzureAuthConfig reports whether a cluster config map uses Azure Workload Identity or Managed Identity.
func IsAzureAuthConfig(cfg map[string]string) bool {
	if cfg == nil {
		return false
	}
	return IsAzureAuthType(strings.TrimSpace(cfg[AuthTypeKey]))
}

// ParseAzureAuthConfig extracts AzureAuthConfig from a cluster config map.
func ParseAzureAuthConfig(cfg map[string]string) (*AzureAuthConfig, bool) {
	if !IsAzureAuthConfig(cfg) {
		return nil, false
	}
	return &AzureAuthConfig{
		AuthType: strings.TrimSpace(cfg[AuthTypeKey]),
		ClientID: strings.TrimSpace(cfg[AzureClientIdKey]),
		TenantID: strings.TrimSpace(cfg[AzureTenantIdKey]),
		Scope:    strings.TrimSpace(cfg[AzureTokenScopeKey]),
	}, true
}

// EncodeSentinel encodes AzureAuthConfig into an internal bearer-token sentinel consumed by AzureAwareKubeConfigBuilder.
func EncodeSentinel(cfg AzureAuthConfig) string {
	raw, _ := json.Marshal(cfg)
	return sentinelPrefix + base64.RawURLEncoding.EncodeToString(raw)
}

// IsAzureAuthSentinel reports whether token is an internal Azure auth sentinel.
func IsAzureAuthSentinel(token string) bool {
	return strings.HasPrefix(token, sentinelPrefix)
}

// DecodeSentinel parses an internal Azure auth sentinel back into AzureAuthConfig.
func DecodeSentinel(token string) (*AzureAuthConfig, bool) {
	if !IsAzureAuthSentinel(token) {
		return nil, false
	}
	payload := strings.TrimPrefix(token, sentinelPrefix)
	raw, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return nil, false
	}
	var cfg AzureAuthConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, false
	}
	if !IsAzureAuthType(cfg.AuthType) {
		return nil, false
	}
	return &cfg, true
}

// ResolveClusterBearerSentinel returns the internal Azure sentinel for Azure-authenticated clusters,
// or the static bearer_token for legacy clusters.
func ResolveClusterBearerSentinel(cfg map[string]string) string {
	if azureCfg, ok := ParseAzureAuthConfig(cfg); ok {
		return EncodeSentinel(*azureCfg)
	}
	if cfg == nil {
		return ""
	}
	return cfg[commonBean.BearerToken]
}

// SanitizedClusterConfig strips static secret material while retaining non-secret Azure identity metadata
// so API responses can render cluster auth mode without exposing credentials.
func SanitizedClusterConfig(cfg map[string]string) map[string]string {
	out := map[string]string{
		commonBean.BearerToken: "",
	}
	if cfg == nil {
		return out
	}
	for _, k := range nonSecretAzureMetadataKeys {
		if v := strings.TrimSpace(cfg[k]); v != "" {
			out[k] = v
		}
	}
	return out
}

// ScrubStaticSecretsForAzureAuth deletes legacy static token/client-cert entries when Azure identity auth is enabled.
func ScrubStaticSecretsForAzureAuth(cfg map[string]string) {
	if !IsAzureAuthConfig(cfg) {
		return
	}
	delete(cfg, commonBean.BearerToken)
	delete(cfg, commonBean.TlsKey)
	delete(cfg, commonBean.CertData)
}

// ConfigAuthChanged reports whether Azure identity fields changed between two cluster config maps.
func ConfigAuthChanged(oldCfg, newCfg map[string]string) bool {
	for _, k := range nonSecretAzureMetadataKeys {
		if strings.TrimSpace(oldCfg[k]) != strings.TrimSpace(newCfg[k]) {
			return true
		}
	}
	return false
}

type cachedTokenEntry struct {
	mu    sync.Mutex
	token azcore.AccessToken
}

type CredentialFactory func(cfg AzureAuthConfig) (azcore.TokenCredential, error)

// TokenProvider mints and caches Entra ID access tokens for AKS and ARM using Workload Identity or Managed Identity.
type TokenProvider struct {
	logger      *zap.SugaredLogger
	credFactory CredentialFactory
	now         func() time.Time

	creds  sync.Map // string -> azcore.TokenCredential
	tokens sync.Map // string -> *cachedTokenEntry
}

var (
	defaultProviderOnce sync.Once
	defaultProvider     *TokenProvider
)

// DefaultTokenProvider returns the process-wide TokenProvider singleton.
func DefaultTokenProvider(logger *zap.SugaredLogger) *TokenProvider {
	defaultProviderOnce.Do(func() {
		defaultProvider = NewTokenProvider(logger)
	})
	return defaultProvider
}

func NewTokenProvider(logger *zap.SugaredLogger) *TokenProvider {
	if logger == nil {
		logger = zap.NewNop().Sugar()
	}
	return &TokenProvider{
		logger:      logger,
		credFactory: defaultCredentialFactory,
		now:         time.Now,
	}
}

func defaultCredentialFactory(cfg AzureAuthConfig) (azcore.TokenCredential, error) {
	switch cfg.AuthType {
	case AuthTypeWorkloadIdentity:
		tokenFile := os.Getenv("AZURE_FEDERATED_TOKEN_FILE")
		clientID := cfg.ClientID
		if clientID == "" {
			clientID = os.Getenv("AZURE_CLIENT_ID")
		}
		tenantID := cfg.TenantID
		if tenantID == "" {
			tenantID = os.Getenv("AZURE_TENANT_ID")
		}
		if tokenFile != "" && clientID != "" && tenantID != "" {
			return azidentity.NewWorkloadIdentityCredential(&azidentity.WorkloadIdentityCredentialOptions{
				ClientID:      clientID,
				TenantID:      tenantID,
				TokenFilePath: tokenFile,
			})
		}
		return azidentity.NewDefaultAzureCredential(&azidentity.DefaultAzureCredentialOptions{
			TenantID: tenantID,
		})
	case AuthTypeManagedIdentity:
		opts := &azidentity.ManagedIdentityCredentialOptions{}
		if cfg.ClientID != "" {
			opts.ID = azidentity.ClientID(cfg.ClientID)
		}
		return azidentity.NewManagedIdentityCredential(opts)
	default:
		return nil, fmt.Errorf("unsupported azure auth type %q", cfg.AuthType)
	}
}

func (p *TokenProvider) GetCredential(cfg AzureAuthConfig) (azcore.TokenCredential, error) {
	key := cfg.credCacheKey()
	if existing, ok := p.creds.Load(key); ok {
		return existing.(azcore.TokenCredential), nil
	}
	cred, err := p.credFactory(cfg)
	if err != nil {
		return nil, err
	}
	actual, _ := p.creds.LoadOrStore(key, cred)
	return actual.(azcore.TokenCredential), nil
}

// GetToken returns a valid Entra ID access token for cfg, refreshing proactively before expiry.
func (p *TokenProvider) GetToken(ctx context.Context, cfg AzureAuthConfig) (string, error) {
	entryAny, _ := p.tokens.LoadOrStore(cfg.tokenCacheKey(), &cachedTokenEntry{})
	entry := entryAny.(*cachedTokenEntry)

	entry.mu.Lock()
	defer entry.mu.Unlock()

	if entry.token.Token != "" && p.now().Add(tokenRefreshMargin).Before(entry.token.ExpiresOn) {
		return entry.token.Token, nil
	}

	cred, err := p.GetCredential(cfg)
	if err != nil {
		return "", fmt.Errorf("azure identity credential initialization failed: %w", err)
	}

	reqCtx := ctx
	if reqCtx == nil {
		reqCtx = context.Background()
	}
	if _, hasDeadline := reqCtx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		reqCtx, cancel = context.WithTimeout(reqCtx, tokenRequestTimeout)
		defer cancel()
	}

	at, err := cred.GetToken(reqCtx, policy.TokenRequestOptions{
		Scopes: []string{cfg.effectiveScope()},
	})
	if err != nil {
		return "", fmt.Errorf("failed to acquire azure access token for scope %s: %w", cfg.effectiveScope(), err)
	}

	entry.token = at
	return at.Token, nil
}

// ResolveRuntimeToken returns a fresh Entra ID bearer token for Azure-authenticated cluster configs
// (used when invoking external gRPC services such as kubelink), or the static bearer token otherwise.
func ResolveRuntimeToken(ctx context.Context, cfg map[string]string, logger *zap.SugaredLogger) (string, error) {
	if azureCfg, ok := ParseAzureAuthConfig(cfg); ok {
		return DefaultTokenProvider(logger).GetToken(ctx, *azureCfg)
	}
	if cfg == nil {
		return "", nil
	}
	return cfg[commonBean.BearerToken], nil
}

// AzureAwareKubeConfigBuilder wraps k8s.KubeConfigBuilder to inject dynamic Entra ID bearer tokens via WrapTransport.
type AzureAwareKubeConfigBuilder struct {
	base     *k8s.KubeConfigBuilder
	logger   *zap.SugaredLogger
	provider *TokenProvider
}

func NewAzureAwareKubeConfigBuilder(logger *zap.SugaredLogger, provider *TokenProvider) *AzureAwareKubeConfigBuilder {
	if provider == nil {
		provider = DefaultTokenProvider(logger)
	}
	return &AzureAwareKubeConfigBuilder{
		base:     k8s.NewKubeConfigBuilder(),
		logger:   logger,
		provider: provider,
	}
}

func (b *AzureAwareKubeConfigBuilder) BuildKubeConfigForCluster(clusterConfig *k8s.ClusterConfig) (*rest.Config, error) {
	restConfig, err := b.base.BuildKubeConfigForCluster(clusterConfig)
	if err != nil {
		return nil, err
	}
	if clusterConfig == nil {
		return restConfig, nil
	}
	azureCfg, ok := DecodeSentinel(clusterConfig.BearerToken)
	if !ok {
		return restConfig, nil
	}

	// Never send the internal sentinel over the wire; attach a dynamic WrapTransport that refreshes tokens before expiry.
	restConfig.BearerToken = ""
	existingWrap := restConfig.WrapTransport
	cfgCopy := *azureCfg
	provider := b.provider
	restConfig.WrapTransport = func(rt http.RoundTripper) http.RoundTripper {
		if existingWrap != nil {
			rt = existingWrap(rt)
		}
		return &azureBearerRoundTripper{
			base:     rt,
			provider: provider,
			cfg:      cfgCopy,
		}
	}
	return restConfig, nil
}

type azureBearerRoundTripper struct {
	base     http.RoundTripper
	provider *TokenProvider
	cfg      AzureAuthConfig
}

func (rt *azureBearerRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	base := rt.base
	if base == nil {
		base = http.DefaultTransport
	}
	// Guard against double-wrapping when USE_CUSTOM_HTTP_TRANSPORT wraps the transport before HTTPClientFor.
	if req.Header.Get("Authorization") != "" {
		return base.RoundTrip(req)
	}
	token, err := rt.provider.GetToken(req.Context(), rt.cfg)
	if err != nil {
		return nil, err
	}
	cloned := req.Clone(req.Context())
	cloned.Header.Set("Authorization", "Bearer "+token)
	return base.RoundTrip(cloned)
}

// NewAzureAwareK8sUtil constructs a k8s.K8sServiceImpl backed by AzureAwareKubeConfigBuilder.
func NewAzureAwareK8sUtil(logger *zap.SugaredLogger, runTimeConfig *k8s.RuntimeConfig) (*k8s.K8sServiceImpl, error) {
	builder := NewAzureAwareKubeConfigBuilder(logger, DefaultTokenProvider(logger))
	return k8s.NewK8sUtilBuilder(logger, runTimeConfig, builder)
}
