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

package sso

import "testing"

func TestValidateConnectorConfig(t *testing.T) {
	tests := []struct {
		name    string
		cfg     Config
		wantErr bool
	}{
		{
			name: "microsoft clientAssertion env var valid",
			cfg: Config{
				Type: "microsoft",
				Config: map[string]interface{}{
					"clientID":        "$AZURE_CLIENT_ID",
					"clientAssertion": "$AZURE_FEDERATED_TOKEN_FILE",
					"tenant":          "$AZURE_TENANT_ID",
				},
			},
			wantErr: false,
		},
		{
			name: "microsoft clientAssertion projected path valid",
			cfg: Config{
				Type: "microsoft",
				Config: map[string]interface{}{
					"clientID":        "app-id",
					"clientAssertion": "/var/run/secrets/azure/tokens/azure-identity-token",
				},
			},
			wantErr: false,
		},
		{
			name: "rejects clientSecret and clientAssertion together",
			cfg: Config{
				Type: "microsoft",
				Config: map[string]interface{}{
					"clientID":        "app-id",
					"clientSecret":    "super-secret",
					"clientAssertion": "$AZURE_FEDERATED_TOKEN_FILE",
				},
			},
			wantErr: true,
		},
		{
			name: "rejects clientAssertion on non-microsoft connector",
			cfg: Config{
				Type: "oidc",
				Config: map[string]interface{}{
					"clientID":        "app-id",
					"clientAssertion": "$AZURE_FEDERATED_TOKEN_FILE",
				},
			},
			wantErr: true,
		},
		{
			name: "rejects path traversal in clientAssertion",
			cfg: Config{
				Type: "microsoft",
				Config: map[string]interface{}{
					"clientID":        "app-id",
					"clientAssertion": "/var/run/secrets/../../etc/passwd",
				},
			},
			wantErr: true,
		},
		{
			name: "rejects arbitrary file path in clientAssertion",
			cfg: Config{
				Type: "microsoft",
				Config: map[string]interface{}{
					"clientID":        "app-id",
					"clientAssertion": "/etc/passwd",
				},
			},
			wantErr: true,
		},
		{
			name: "rejects microsoft connector with neither clientSecret nor clientAssertion",
			cfg: Config{
				Type: "microsoft",
				Config: map[string]interface{}{
					"clientID": "app-id",
				},
			},
			wantErr: true,
		},
		{
			name: "accepts microsoft connector with clientSecret only",
			cfg: Config{
				Type: "microsoft",
				Config: map[string]interface{}{
					"clientID":     "app-id",
					"clientSecret": "my-secret",
				},
			},
			wantErr: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.cfg.validateConnectorConfig()
			if (err != nil) != tc.wantErr {
				t.Fatalf("validateConnectorConfig() error = %v, wantErr %v", err, tc.wantErr)
			}
		})
	}
}

func TestUpdateCredentialsFromBaseSwitchesModesCleanly(t *testing.T) {
	base := &Config{
		Type: "microsoft",
		Config: map[string]interface{}{
			"clientID":     "old-client-id",
			"clientSecret": "old-secret",
		},
	}

	incomingWI := &Config{
		Type: "microsoft",
		Config: map[string]interface{}{
			"clientID":        "$AZURE_CLIENT_ID",
			"clientAssertion": "$AZURE_FEDERATED_TOKEN_FILE",
			"clientSecret":    "",
		},
	}
	incomingWI.updateCredentialsFromBase(base)
	if _, exists := incomingWI.Config[ClientSecret]; exists {
		t.Fatalf("expected clientSecret to be purged when switching to clientAssertion")
	}
	if incomingWI.Config[ClientID] != "$AZURE_CLIENT_ID" {
		t.Fatalf("expected $AZURE_CLIENT_ID to be preserved, got %v", incomingWI.Config[ClientID])
	}

	baseWI := &Config{
		Type: "microsoft",
		Config: map[string]interface{}{
			"clientID":        "$AZURE_CLIENT_ID",
			"clientAssertion": "$AZURE_FEDERATED_TOKEN_FILE",
		},
	}
	incomingSecret := &Config{
		Type: "microsoft",
		Config: map[string]interface{}{
			"clientID":     "new-id",
			"clientSecret": "new-secret",
		},
	}
	incomingSecret.updateCredentialsFromBase(baseWI)
	if _, exists := incomingSecret.Config[ClientAssertion]; exists {
		t.Fatalf("expected clientAssertion to be purged when switching back to clientSecret")
	}
}

func TestSecureCredentialsPreservesWorkloadIdentityRefs(t *testing.T) {
	cfg := &Config{
		Type: "microsoft",
		Config: map[string]interface{}{
			"clientID":        "$AZURE_CLIENT_ID",
			"clientAssertion": "$AZURE_FEDERATED_TOKEN_FILE",
			"tenant":          "$AZURE_TENANT_ID",
		},
	}
	cfg.secureCredentials()
	if cfg.Config[ClientID] != "$AZURE_CLIENT_ID" {
		t.Fatalf("expected clientID env var ref to remain unmasked, got %v", cfg.Config[ClientID])
	}
	if cfg.Config[ClientAssertion] != "$AZURE_FEDERATED_TOKEN_FILE" {
		t.Fatalf("expected clientAssertion to remain unmasked, got %v", cfg.Config[ClientAssertion])
	}
}

func TestDexImageSupportsClientAssertion(t *testing.T) {
	cases := map[string]bool{
		"ghcr.io/dexidp/dex:v2.46.0":  true,
		"ghcr.io/dexidp/dex:v2.46.1":  true,
		"ghcr.io/dexidp/dex:v2.47.1":  true,
		"ghcr.io/dexidp/dex:v3.0.0":        true,
		"quay.io/devtron/dex:v2.30.2":      false,
		"ghcr.io/dexidp/dex:v2.45.9":       false,
		"ghcr.io/dexidp/dex:latest":        false,
	}
	for img, want := range cases {
		if got := dexImageSupportsClientAssertion(img); got != want {
			t.Errorf("dexImageSupportsClientAssertion(%q) = %v, want %v", img, got, want)
		}
	}
}
