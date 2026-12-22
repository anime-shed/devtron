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
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/devtron-labs/common-lib/utils/k8s"
	"github.com/devtron-labs/common-lib/utils/k8s/commonBean"
	"go.uber.org/zap"
	"k8s.io/client-go/rest"
)

type fakeCredential struct {
	calls     atomic.Int32
	token     string
	expiresOn time.Time
}

func (f *fakeCredential) GetToken(_ context.Context, _ policy.TokenRequestOptions) (azcore.AccessToken, error) {
	n := f.calls.Add(1)
	tok := f.token
	if n > 1 {
		tok = f.token + "-refreshed"
	}
	return azcore.AccessToken{
		Token:     tok,
		ExpiresOn: f.expiresOn,
	}, nil
}

func TestSentinelRoundTripAndSanitization(t *testing.T) {
	cfgMap := map[string]string{
		AuthTypeKey:            AuthTypeWorkloadIdentity,
		AzureClientIdKey:       "f108fc9d-f7fe-4314-b528-f2042125cc63",
		AzureTenantIdKey:       "a797b4e5-32f0-48af-a044-0ba31874fa00",
		AzureSubscriptionIdKey: "a61f85e9-5461-4772-9add-46e5e1b93613",
		AzureResourceGroupKey:  "fa-common",
		AzureClusterNameKey:    "fa-common",
		commonBean.BearerToken: "stale-static-token",
		commonBean.TlsKey:      "stale-key",
		commonBean.CertData:    "stale-cert",
	}

	sentinel := ResolveClusterBearerSentinel(cfgMap)
	if !IsAzureAuthSentinel(sentinel) {
		t.Fatalf("expected sentinel, got %q", sentinel)
	}
	decoded, ok := DecodeSentinel(sentinel)
	if !ok {
		t.Fatalf("failed to decode sentinel")
	}
	if decoded.AuthType != AuthTypeWorkloadIdentity || decoded.ClientID != "f108fc9d-f7fe-4314-b528-f2042125cc63" {
		t.Fatalf("unexpected decoded config: %+v", decoded)
	}
	if decoded.effectiveScope() != DefaultAKSTokenScope {
		t.Fatalf("unexpected default scope: %s", decoded.effectiveScope())
	}

	sanitized := SanitizedClusterConfig(cfgMap)
	if sanitized[commonBean.BearerToken] != "" {
		t.Fatalf("expected bearer_token to be empty")
	}
	if sanitized[commonBean.TlsKey] != "" || sanitized[commonBean.CertData] != "" {
		t.Fatalf("expected tls secrets to be stripped")
	}
	if sanitized[AuthTypeKey] != AuthTypeWorkloadIdentity || sanitized[AzureClusterNameKey] != "fa-common" {
		t.Fatalf("expected azure metadata to be preserved, got %+v", sanitized)
	}

	ScrubStaticSecretsForAzureAuth(cfgMap)
	if _, exists := cfgMap[commonBean.BearerToken]; exists {
		t.Fatalf("expected bearer_token to be scrubbed")
	}
}

func TestTokenProviderCachesAndRefreshesBeforeExpiry(t *testing.T) {
	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	fakeCred := &fakeCredential{
		token:     "tok-v1",
		expiresOn: now.Add(60 * time.Minute),
	}

	p := NewTokenProvider(zap.NewNop().Sugar())
	p.now = func() time.Time { return now }
	p.credFactory = func(_ AzureAuthConfig) (azcore.TokenCredential, error) {
		return fakeCred, nil
	}

	cfg := AzureAuthConfig{AuthType: AuthTypeWorkloadIdentity}

	tok1, err := p.GetToken(context.Background(), cfg)
	if err != nil || tok1 != "tok-v1" {
		t.Fatalf("got (%q, %v), want (tok-v1, nil)", tok1, err)
	}
	// Cached hit 30 minutes later.
	now = now.Add(30 * time.Minute)
	tok2, err := p.GetToken(context.Background(), cfg)
	if err != nil || tok2 != "tok-v1" || fakeCred.calls.Load() != 1 {
		t.Fatalf("expected cached token hit, got tok=%q calls=%d err=%v", tok2, fakeCred.calls.Load(), err)
	}

	// Within 5-minute refresh window (56 minutes elapsed): must refresh proactively!
	now = now.Add(26 * time.Minute)
	fakeCred.expiresOn = now.Add(60 * time.Minute)
	tok3, err := p.GetToken(context.Background(), cfg)
	if err != nil || tok3 != "tok-v1-refreshed" || fakeCred.calls.Load() != 2 {
		t.Fatalf("expected proactive token refresh, got tok=%q calls=%d err=%v", tok3, fakeCred.calls.Load(), err)
	}
}

func TestAzureAwareKubeConfigBuilderInjectsDynamicBearerHeader(t *testing.T) {
	var seenAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenAuth = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	now := time.Now().UTC()
	fakeCred := &fakeCredential{
		token:     "entra-jwt-live",
		expiresOn: now.Add(time.Hour),
	}
	p := NewTokenProvider(zap.NewNop().Sugar())
	p.credFactory = func(_ AzureAuthConfig) (azcore.TokenCredential, error) {
		return fakeCred, nil
	}

	builder := NewAzureAwareKubeConfigBuilder(zap.NewNop().Sugar(), p)
	sentinel := EncodeSentinel(AzureAuthConfig{AuthType: AuthTypeWorkloadIdentity})
	restCfg, err := builder.BuildKubeConfigForCluster(&k8s.ClusterConfig{
		Host:        srv.URL,
		BearerToken: sentinel,
	})
	if err != nil {
		t.Fatalf("BuildKubeConfigForCluster failed: %v", err)
	}
	if restCfg.BearerToken != "" {
		t.Fatalf("expected sentinel to be stripped from rest.Config.BearerToken, got %q", restCfg.BearerToken)
	}

	httpClient, err := rest.HTTPClientFor(restCfg)
	if err != nil {
		t.Fatalf("rest.HTTPClientFor failed: %v", err)
	}
	resp, err := httpClient.Get(srv.URL + "/livez")
	if err != nil {
		t.Fatalf("http get failed: %v", err)
	}
	resp.Body.Close()

	if seenAuth != "Bearer entra-jwt-live" {
		t.Fatalf("expected Authorization header 'Bearer entra-jwt-live', got %q", seenAuth)
	}
}
