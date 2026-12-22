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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"go.uber.org/zap"
)

func generateTestCAPEM(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed generating key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-aks-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("failed creating cert: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestAKSDiscoveryClientMultiSubAndEndpointExtraction(t *testing.T) {
	caPEM := generateTestCAPEM(t)
	caB64 := base64.StdEncoding.EncodeToString(caPEM)
	sampleKubeconfig := `apiVersion: v1
kind: Config
clusters:
- name: fa-debug
  cluster:
    server: https://fa-debug-dns-12345.hcp.centralindia.azmk8s.io:443
    certificate-authority-data: ` + caB64 + `
users:
- name: clusterUser
  user:
    exec:
      command: kubelogin
`
	b64Kubeconfig := base64.StdEncoding.EncodeToString([]byte(sampleKubeconfig))

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer arm-tok" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/subscriptions":
			w.Write([]byte(`{"value":[{"subscriptionId":"sub-1","displayName":"FieldAssist","state":"Enabled"},{"subscriptionId":"sub-2","displayName":"DisabledSub","state":"Disabled"}]}`))
		case "/subscriptions/sub-1/providers/Microsoft.ContainerService/managedClusters":
			w.Write([]byte(`{"value":[
				{"id":"/subscriptions/sub-1/resourcegroups/fa-debug/providers/Microsoft.ContainerService/managedClusters/fa-debug","name":"fa-debug","location":"centralindia","properties":{"fqdn":"fa-debug-dns-12345.hcp.centralindia.azmk8s.io","kubernetesVersion":"1.32.0","provisioningState":"Succeeded","powerState":{"code":"Running"},"aadProfile":{"managed":true,"enableAzureRBAC":true},"disableLocalAccounts":false}},
				{"id":"/subscriptions/sub-1/resourcegroups/legacy-rg/providers/Microsoft.ContainerService/managedClusters/legacy-aks","name":"legacy-aks","location":"centralindia","properties":{"fqdn":"legacy.hcp.centralindia.azmk8s.io","kubernetesVersion":"1.30.0","provisioningState":"Succeeded"}}
			]}`))
		case "/subscriptions/sub-1/resourceGroups/fa-debug/providers/Microsoft.ContainerService/managedClusters/fa-debug/listClusterUserCredential":
			w.Write([]byte(`{"kubeconfigs":[{"name":"clusterUser","value":"` + b64Kubeconfig + `"}]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	provider := NewTokenProvider(zap.NewNop().Sugar())
	provider.credFactory = func(_ AzureAuthConfig) (azcore.TokenCredential, error) {
		return &fakeCredential{token: "arm-tok", expiresOn: time.Now().Add(time.Hour)}, nil
	}
	client := NewAKSDiscoveryClient(zap.NewNop().Sugar(), provider)
	client.armBaseURL = srv.URL

	clusters, err := client.DiscoverAKSClusters(context.Background(), "", AuthTypeWorkloadIdentity, "", "")
	if err != nil {
		t.Fatalf("DiscoverAKSClusters failed: %v", err)
	}
	if len(clusters) != 2 {
		t.Fatalf("expected 2 clusters, got %d", len(clusters))
	}
	if !clusters[0].WorkloadIdentityReady || clusters[0].ResourceGroup != "fa-debug" {
		t.Fatalf("expected fa-debug WI-ready, got %+v", clusters[0])
	}
	if clusters[1].WorkloadIdentityReady {
		t.Fatalf("expected legacy-aks NOT WI-ready, got %+v", clusters[1])
	}

	ep, err := client.GetAKSClusterEndpointInfo(context.Background(), "sub-1", "fa-debug", "fa-debug", AuthTypeWorkloadIdentity, "", "")
	if err != nil {
		t.Fatalf("GetAKSClusterEndpointInfo failed: %v", err)
	}
	if ep.ServerUrl != "https://fa-debug-dns-12345.hcp.centralindia.azmk8s.io:443" {
		t.Fatalf("unexpected serverUrl: %s", ep.ServerUrl)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(ep.CAData)) {
		t.Fatalf("expected CAData to be decoded PEM accepted by x509.CertPool, got: %q", ep.CAData)
	}
}

func TestAKSDiscoveryRejectsCrossHostNextLinkAndSanitizesErrors(t *testing.T) {
	if err := validateARMNextLink("https://management.azure.com", "https://evil.example.com/steal"); err == nil {
		t.Fatalf("expected cross-host nextLink to be rejected")
	}
	if err := validateARMNextLink("https://management.azure.com", "https://management.azure.com/subscriptions?skiptoken=abc"); err != nil {
		t.Fatalf("expected same-host nextLink to succeed, got %v", err)
	}

	err := formatARMError(http.StatusForbidden, []byte(`{"error":{"code":"AuthorizationFailed","message":"no permission"}}`))
	if !strings.Contains(err.Error(), "AuthorizationFailed") || strings.Contains(err.Error(), "management.azure.com") {
		t.Fatalf("unexpected formatted ARM error: %v", err)
	}
}
