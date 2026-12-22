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
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"go.uber.org/zap"
)

func TestAKSDiscoveryClientMultiSubAndEndpointExtraction(t *testing.T) {
	sampleKubeconfig := `apiVersion: v1
kind: Config
clusters:
- name: fa-debug
  cluster:
    server: https://fa-debug-dns-12345.hcp.centralindia.azmk8s.io:443
    certificate-authority-data: LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0t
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
	if ep.CAData != "LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0t" {
		t.Fatalf("unexpected CAData: %s", ep.CAData)
	}
}
