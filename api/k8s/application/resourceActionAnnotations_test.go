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

package application

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	commonK8s "github.com/devtron-labs/common-lib/utils/k8s"
	bean3 "github.com/devtron-labs/devtron/pkg/k8s/bean"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

const testDeploymentPatch = `{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"demo","namespace":"prod","annotations":{"existing":"keep"}},"spec":{"selector":{"matchLabels":{"app":"demo"}},"template":{"metadata":{"labels":{"app":"demo"},"annotations":{"existing-template":"keep"}},"spec":{"containers":[{"name":"app","image":"example/app:1"}]}}}}`

func decodeInjectedPatch(t *testing.T, patch string) map[string]interface{} {
	t.Helper()
	var obj map[string]interface{}
	if err := json.Unmarshal([]byte(patch), &obj); err != nil {
		t.Fatalf("expected injected patch to be valid JSON: %v", err)
	}
	return obj
}

func nestedString(t *testing.T, obj map[string]interface{}, path ...string) string {
	t.Helper()
	current := obj
	for index, key := range path {
		if index == len(path)-1 {
			value, ok := current[key].(string)
			if !ok {
				t.Fatalf("expected string at path %v, got %#v", path, current[key])
			}
			return value
		}

		next, ok := current[key].(map[string]interface{})
		if !ok {
			t.Fatalf("expected object at path %v, got %#v", path[:index+1], current[key])
		}
		current = next
	}
	t.Fatalf("path %v does not end at a string value", path)
	return ""
}

func annotationMapAtPath(t *testing.T, obj map[string]interface{}, path ...string) map[string]interface{} {
	t.Helper()
	current := obj
	for _, key := range path {
		next, ok := current[key].(map[string]interface{})
		if !ok {
			t.Fatalf("expected object at path %v, got %#v", path, current[key])
		}
		current = next
	}
	return current
}

func rolloutRestartRequest(patch string) *bean3.ResourceRequestBean {
	return &bean3.ResourceRequestBean{
		ClusterId: 2,
		Operation: ResourceOperationRolloutRestart,
		K8sRequest: &commonK8s.K8sRequestBean{
			Patch: patch,
			ResourceIdentifier: commonK8s.ResourceIdentifier{
				Name:      "demo",
				Namespace: "prod",
				GroupVersionKind: schema.GroupVersionKind{
					Group:   "apps",
					Version: "v1",
					Kind:    "Deployment",
				},
			},
		},
	}
}

func TestInjectUserActionAnnotationsForRegularUpdate(t *testing.T) {
	patch := `{"metadata":{"name":"demo","annotations":{"existing":"keep"}},"spec":{"replicas":2}}`
	actionTime := time.Date(2026, 3, 8, 12, 30, 0, 0, time.UTC)

	updatedPatch := injectUserActionAnnotations(patch, "user@example.com", "", "", actionTime)
	obj := decodeInjectedPatch(t, updatedPatch)

	if got := nestedString(t, obj, "metadata", "annotations", devtronLastChangedByAnnotation); got != "user@example.com" {
		t.Fatalf("expected last-changed-by user, got %q", got)
	}
	if got := nestedString(t, obj, "metadata", "annotations", "existing"); got != "keep" {
		t.Fatalf("expected existing annotation to be preserved, got %q", got)
	}
	annotations := annotationMapAtPath(t, obj, "metadata", "annotations")
	if _, exists := annotations[devtronLastActionAnnotation]; exists {
		t.Fatal("regular update must not be marked as a rollout restart")
	}
	if _, exists := obj["spec"].(map[string]interface{})["template"]; exists {
		t.Fatal("regular update must not create a pod template")
	}
}

func TestInjectUserActionAnnotationsForRolloutRestart(t *testing.T) {
	actionTime := time.Date(2026, 3, 8, 12, 30, 0, 123456789, time.UTC)
	expectedTimestamp := "2026-03-08T12:30:00.123456789Z"

	updatedPatch := injectUserActionAnnotations(testDeploymentPatch, "user@example.com", ResourceOperationRolloutRestart, resourceActionSourceResourceBrowser, actionTime)
	obj := decodeInjectedPatch(t, updatedPatch)

	for _, path := range [][]string{
		{"metadata", "annotations"},
		{"spec", "template", "metadata", "annotations"},
	} {
		annotations := annotationMapAtPath(t, obj, path...)
		if got := annotations[devtronLastActionAnnotation]; got != ResourceOperationRolloutRestart {
			t.Fatalf("expected action at %v, got %#v", path, got)
		}
		if got := annotations[devtronLastChangedByAnnotation]; got != "user@example.com" {
			t.Fatalf("expected canonical actor at %v, got %#v", path, got)
		}
		if got := annotations[devtronLastActionAtAnnotation]; got != expectedTimestamp {
			t.Fatalf("expected timestamp at %v, got %#v", path, got)
		}
		if got := annotations[devtronLastActionSourceAnnotation]; got != resourceActionSourceResourceBrowser {
			t.Fatalf("expected source at %v, got %#v", path, got)
		}
		if got := annotations[devtronRestartedAtAnnotation]; got != expectedTimestamp {
			t.Fatalf("expected restartedAt at %v, got %#v", path, got)
		}
		if _, exists := annotations["devtron.ai/last-action-by"]; exists {
			t.Fatalf("parallel actor key must not be emitted at %v", path)
		}
	}

	if got := nestedString(t, obj, "spec", "template", "metadata", "annotations", devtronActivityAnnotation); got != expectedTimestamp {
		t.Fatalf("expected template activity %q, got %q", expectedTimestamp, got)
	}
	if got := nestedString(t, obj, "metadata", "annotations", "existing"); got != "keep" {
		t.Fatalf("expected existing workload annotation to be preserved, got %q", got)
	}
	if got := nestedString(t, obj, "spec", "template", "metadata", "annotations", "existing-template"); got != "keep" {
		t.Fatalf("expected existing template annotation to be preserved, got %q", got)
	}
	containers := obj["spec"].(map[string]interface{})["template"].(map[string]interface{})["spec"].(map[string]interface{})["containers"].([]interface{})
	if len(containers) != 1 {
		t.Fatalf("expected workload containers to be preserved, got %#v", containers)
	}
}

func TestInjectUserActionAnnotationsDoesNotCreateMissingTemplate(t *testing.T) {
	patch := `{"metadata":{"name":"configmap"},"data":{"key":"value"}}`
	updatedPatch := injectUserActionAnnotations(patch, "user@example.com", ResourceOperationRolloutRestart, resourceActionSourceResourceBrowser, time.Now())
	obj := decodeInjectedPatch(t, updatedPatch)

	if _, exists := obj["spec"]; exists {
		t.Fatalf("rollout restart operation must not invent spec.template for non-workload objects: %#v", obj["spec"])
	}
	if got := nestedString(t, obj, "metadata", "annotations", devtronLastActionAnnotation); got != ResourceOperationRolloutRestart {
		t.Fatalf("expected top-level action annotation, got %q", got)
	}
}

func TestInjectUserActionAnnotationsLeavesInvalidOrEmptyPatchUnchanged(t *testing.T) {
	for _, patch := range []string{"", "not-json"} {
		if got := injectUserActionAnnotations(patch, "user@example.com", ResourceOperationRolloutRestart, resourceActionSourceResourceBrowser, time.Now()); got != patch {
			t.Fatalf("expected patch %q to remain unchanged, got %q", patch, got)
		}
	}
}

func TestValidateAndInjectUserActionAnnotationsForResourceBrowserRestart(t *testing.T) {
	request := rolloutRestartRequest(testDeploymentPatch)

	if err := validateAndInjectUserActionAnnotations(request, "user@example.com", time.Now()); err != nil {
		t.Fatalf("expected valid rollout restart request, got %v", err)
	}
	obj := decodeInjectedPatch(t, request.K8sRequest.Patch)
	if got := nestedString(t, obj, "spec", "template", "metadata", "annotations", devtronLastActionSourceAnnotation); got != resourceActionSourceResourceBrowser {
		t.Fatalf("expected resource-browser source, got %q", got)
	}
}

func TestValidateAndInjectUserActionAnnotationsRejectsInvalidRestartRequests(t *testing.T) {
	tests := []struct {
		name        string
		mutate      func(*bean3.ResourceRequestBean)
		userEmail   string
		errorSubstr string
	}{
		{
			name: "unsupported operation",
			mutate: func(request *bean3.ResourceRequestBean) {
				request.Operation = "delete"
			},
			userEmail:   "user@example.com",
			errorSubstr: "unsupported resource operation",
		},
		{
			name: "unsupported workload kind",
			mutate: func(request *bean3.ResourceRequestBean) {
				request.K8sRequest.ResourceIdentifier.GroupVersionKind.Kind = "ConfigMap"
			},
			userEmail:   "user@example.com",
			errorSubstr: "not supported for kind",
		},
		{
			name: "manifest resource mismatch",
			mutate: func(request *bean3.ResourceRequestBean) {
				request.K8sRequest.ResourceIdentifier.Name = "other-deployment"
			},
			userEmail:   "user@example.com",
			errorSubstr: "does not match the selected resource",
		},
		{
			name: "manifest apiVersion mismatch",
			mutate: func(request *bean3.ResourceRequestBean) {
				request.K8sRequest.ResourceIdentifier.GroupVersionKind.Version = "v2"
			},
			userEmail:   "user@example.com",
			errorSubstr: "apiVersion does not match",
		},
		{
			name: "missing pod template",
			mutate: func(request *bean3.ResourceRequestBean) {
				request.K8sRequest.Patch = `{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"demo","namespace":"prod"},"spec":{}}`
			},
			userEmail:   "user@example.com",
			errorSubstr: "requires a workload pod template",
		},
		{
			name:        "missing actor",
			mutate:      func(request *bean3.ResourceRequestBean) {},
			userEmail:   "",
			errorSubstr: "unable to resolve the authenticated user",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := rolloutRestartRequest(testDeploymentPatch)
			test.mutate(request)

			err := validateAndInjectUserActionAnnotations(request, test.userEmail, time.Now())
			if err == nil || !strings.Contains(err.Error(), test.errorSubstr) {
				t.Fatalf("expected error containing %q, got %v", test.errorSubstr, err)
			}
		})
	}
}
