package pipeline

import "testing"

func TestMatchSecretData(t *testing.T) {
	secretData := map[string][]byte{
		"username": []byte("devtron-admin"),
	}

	tests := []struct {
		name          string
		query         string
		expectedKeys  []string
		expectMatched bool
	}{
		{name: "matches decoded secret value", query: "devtron-admin", expectedKeys: []string{"username"}, expectMatched: true},
		{name: "matches secret key", query: "user", expectedKeys: []string{"username"}, expectMatched: true},
		{name: "matches secret name and exposes keys for reveal", query: "database", expectedKeys: []string{"username"}, expectMatched: true},
		{name: "does not match unrelated query", query: "unrelated", expectMatched: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			matchedKeys := matchSecretData(secretData, "database-credentials", tt.query)
			if !tt.expectMatched && len(matchedKeys) != 0 {
				t.Fatalf("expected no result, got %v", matchedKeys)
			}
			if tt.expectMatched && len(matchedKeys) == 0 {
				t.Fatal("expected a secret search result")
			}
			if len(matchedKeys) != len(tt.expectedKeys) {
				t.Fatalf("expected keys %v, got %v", tt.expectedKeys, matchedKeys)
			}
			for index := range tt.expectedKeys {
				if matchedKeys[index] != tt.expectedKeys[index] {
					t.Fatalf("expected keys %v, got %v", tt.expectedKeys, matchedKeys)
				}
			}
		})
	}
}
