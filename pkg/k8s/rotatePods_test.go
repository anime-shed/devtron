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

package k8s

import (
	"encoding/json"
	"testing"
	"time"

	bean5 "github.com/devtron-labs/devtron/pkg/k8s/bean"
)

func TestBuildRotatePodPatchAddsPodVisibleAuditMetadata(t *testing.T) {
	restartTime := time.Date(2026, 3, 8, 12, 30, 0, 123456789, time.UTC)
	patch, err := buildRotatePodPatch("user@example.com", bean5.ResourceActionSourceApplicationDetails, restartTime)
	if err != nil {
		t.Fatalf("expected rotate pod patch, got error %v", err)
	}

	var obj map[string]interface{}
	if err := json.Unmarshal([]byte(patch), &obj); err != nil {
		t.Fatalf("expected valid patch JSON, got %v", err)
	}
	expectedTimestamp := "2026-03-08T12:30:00.123456789Z"
	annotationPaths := [][]string{
		{"metadata", "annotations"},
		{"spec", "template", "metadata", "annotations"},
	}
	for _, path := range annotationPaths {
		current := obj
		for _, key := range path {
			next, ok := current[key].(map[string]interface{})
			if !ok {
				t.Fatalf("expected annotations object at %v, got %#v", path, current[key])
			}
			current = next
		}

		if got := current[bean5.DevtronLastChangedByAnnotation]; got != "user@example.com" {
			t.Fatalf("expected actor at %v, got %#v", path, got)
		}
		if got := current[bean5.DevtronLastActionAnnotation]; got != bean5.ResourceOperationRolloutRestart {
			t.Fatalf("expected action at %v, got %#v", path, got)
		}
		if got := current[bean5.DevtronLastActionAtAnnotation]; got != expectedTimestamp {
			t.Fatalf("expected timestamp at %v, got %#v", path, got)
		}
		if got := current[bean5.DevtronLastActionSourceAnnotation]; got != bean5.ResourceActionSourceApplicationDetails {
			t.Fatalf("expected source at %v, got %#v", path, got)
		}
		if got := current[bean5.DevtronRestartedAtAnnotation]; got != expectedTimestamp {
			t.Fatalf("expected restartedAt at %v, got %#v", path, got)
		}
	}

	templateAnnotations := obj["spec"].(map[string]interface{})["template"].(map[string]interface{})["metadata"].(map[string]interface{})["annotations"].(map[string]interface{})
	if got := templateAnnotations[bean5.DevtronActivityAnnotation]; got != expectedTimestamp {
		t.Fatalf("expected legacy activity timestamp %q, got %#v", expectedTimestamp, got)
	}
}

func TestBuildRotatePodPatchDefaultsSource(t *testing.T) {
	patch, err := buildRotatePodPatch("user@example.com", "", time.Now())
	if err != nil {
		t.Fatalf("expected rotate pod patch, got error %v", err)
	}

	var obj map[string]interface{}
	if err := json.Unmarshal([]byte(patch), &obj); err != nil {
		t.Fatalf("expected valid patch JSON, got %v", err)
	}
	annotations := obj["metadata"].(map[string]interface{})["annotations"].(map[string]interface{})
	if got := annotations[bean5.DevtronLastActionSourceAnnotation]; got != bean5.ResourceActionSourceAPI {
		t.Fatalf("expected default api source, got %#v", got)
	}
}
