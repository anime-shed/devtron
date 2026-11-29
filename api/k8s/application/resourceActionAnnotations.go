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
	"errors"
	"fmt"
	"time"

	bean3 "github.com/devtron-labs/devtron/pkg/k8s/bean"
)

const (
	ResourceOperationRolloutRestart = bean3.ResourceOperationRolloutRestart

	resourceActionSourceAPI             = bean3.ResourceActionSourceAPI
	resourceActionSourceResourceBrowser = bean3.ResourceActionSourceResourceBrowser

	devtronLastChangedByAnnotation    = bean3.DevtronLastChangedByAnnotation
	devtronRestartedAtAnnotation      = bean3.DevtronRestartedAtAnnotation
	devtronActivityAnnotation         = bean3.DevtronActivityAnnotation
	devtronLastActionAnnotation       = bean3.DevtronLastActionAnnotation
	devtronLastActionAtAnnotation     = bean3.DevtronLastActionAtAnnotation
	devtronLastActionSourceAnnotation = bean3.DevtronLastActionSourceAnnotation
)

func ensureAnnotationMap(parent map[string]interface{}, key string) map[string]interface{} {
	if existing, ok := parent[key].(map[string]interface{}); ok {
		return existing
	}
	created := make(map[string]interface{})
	parent[key] = created
	return created
}

func getNestedMap(obj map[string]interface{}, path ...string) (map[string]interface{}, bool) {
	current := obj
	for _, key := range path {
		next, ok := current[key].(map[string]interface{})
		if !ok {
			return nil, false
		}
		current = next
	}
	return current, true
}

func setLastActionAnnotations(annotations map[string]interface{}, operation, actionTimestamp, source string) {
	annotations[devtronLastActionAnnotation] = operation
	annotations[devtronLastActionAtAnnotation] = actionTimestamp
	annotations[devtronLastActionSourceAnnotation] = source
}

func decodePatchObject(patch string) (map[string]interface{}, error) {
	var obj map[string]interface{}
	if err := json.Unmarshal([]byte(patch), &obj); err != nil {
		return nil, err
	}
	return obj, nil
}

func isRestartableWorkloadKind(kind string) bool {
	switch kind {
	case "Deployment", "StatefulSet", "DaemonSet", "Rollout":
		return true
	default:
		return false
	}
}

func validateRolloutRestartRequest(request *bean3.ResourceRequestBean) error {
	if request.K8sRequest == nil || request.K8sRequest.Patch == "" {
		return errors.New("rollout restart requires a resource patch")
	}
	if request.K8sRequest.ResourceIdentifier.Name == "" {
		return errors.New("rollout restart requires a resource name")
	}

	gvk := request.K8sRequest.ResourceIdentifier.GroupVersionKind
	if !isRestartableWorkloadKind(gvk.Kind) {
		return fmt.Errorf("rollout restart is not supported for kind %q", gvk.Kind)
	}

	obj, err := decodePatchObject(request.K8sRequest.Patch)
	if err != nil {
		return errors.New("rollout restart requires a valid resource manifest")
	}
	if obj["kind"] != gvk.Kind {
		return fmt.Errorf("rollout restart manifest kind does not match resource identifier kind %q", gvk.Kind)
	}

	expectedAPIVersion := gvk.Version
	if gvk.Group != "" {
		expectedAPIVersion = gvk.Group + "/" + gvk.Version
	}
	if obj["apiVersion"] != expectedAPIVersion {
		return fmt.Errorf("rollout restart manifest apiVersion does not match resource identifier apiVersion %q", expectedAPIVersion)
	}

	metadata, ok := obj["metadata"].(map[string]interface{})
	if !ok || metadata["name"] != request.K8sRequest.ResourceIdentifier.Name || metadata["namespace"] != request.K8sRequest.ResourceIdentifier.Namespace {
		return errors.New("rollout restart manifest does not match the selected resource")
	}
	if _, ok := getNestedMap(obj, "spec", "template"); !ok {
		return errors.New("rollout restart requires a workload pod template")
	}
	return nil
}

func resourceActionSource(request *bean3.ResourceRequestBean) string {
	if request.AppId == "" && request.ClusterId > 0 {
		return resourceActionSourceResourceBrowser
	}
	return resourceActionSourceAPI
}

func validateAndInjectUserActionAnnotations(request *bean3.ResourceRequestBean, userEmail string, actionTime time.Time) error {
	if request == nil || request.K8sRequest == nil || request.K8sRequest.Patch == "" {
		return nil
	}

	if request.Operation == "" {
		request.K8sRequest.Patch = injectUserActionAnnotations(request.K8sRequest.Patch, userEmail, "", "", actionTime)
		return nil
	}
	if request.Operation != ResourceOperationRolloutRestart {
		return fmt.Errorf("unsupported resource operation %q", request.Operation)
	}
	if err := validateRolloutRestartRequest(request); err != nil {
		return err
	}
	if userEmail == "" {
		return errors.New("unable to resolve the authenticated user for rollout restart")
	}

	request.K8sRequest.Patch = injectUserActionAnnotations(
		request.K8sRequest.Patch,
		userEmail,
		request.Operation,
		resourceActionSource(request),
		actionTime,
	)
	return nil
}

func injectUserActionAnnotations(patch, userEmail, operation, source string, actionTime time.Time) string {
	if patch == "" || (userEmail == "" && operation != ResourceOperationRolloutRestart) {
		return patch
	}

	obj, err := decodePatchObject(patch)
	if err != nil {
		return patch
	}

	metadata := ensureAnnotationMap(obj, "metadata")
	annotations := ensureAnnotationMap(metadata, "annotations")
	if userEmail != "" {
		annotations[devtronLastChangedByAnnotation] = userEmail
	}

	if operation == ResourceOperationRolloutRestart {
		actionTimestamp := actionTime.UTC().Format(time.RFC3339Nano)
		annotations[devtronRestartedAtAnnotation] = actionTimestamp
		setLastActionAnnotations(annotations, operation, actionTimestamp, source)

		if template, ok := getNestedMap(obj, "spec", "template"); ok {
			templateMetadata := ensureAnnotationMap(template, "metadata")
			templateAnnotations := ensureAnnotationMap(templateMetadata, "annotations")
			templateAnnotations[devtronRestartedAtAnnotation] = actionTimestamp
			templateAnnotations[devtronActivityAnnotation] = actionTimestamp
			if userEmail != "" {
				templateAnnotations[devtronLastChangedByAnnotation] = userEmail
			}
			setLastActionAnnotations(templateAnnotations, operation, actionTimestamp, source)
		}
	}

	updatedPatch, err := json.Marshal(obj)
	if err != nil {
		return patch
	}
	return string(updatedPatch)
}
