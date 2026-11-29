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
	"time"

	bean5 "github.com/devtron-labs/devtron/pkg/k8s/bean"
)

func buildRotatePodPatch(userEmail, source string, restartTime time.Time) (string, error) {
	if source == "" {
		source = bean5.ResourceActionSourceAPI
	}
	restartedAt := restartTime.UTC().Format(time.RFC3339Nano)
	workloadAnnotations := map[string]string{
		bean5.DevtronRestartedAtAnnotation:      restartedAt,
		bean5.DevtronLastActionAnnotation:       bean5.ResourceOperationRolloutRestart,
		bean5.DevtronLastActionAtAnnotation:     restartedAt,
		bean5.DevtronLastActionSourceAnnotation: source,
	}
	podTemplateAnnotations := map[string]string{
		bean5.DevtronRestartedAtAnnotation:      restartedAt,
		bean5.DevtronActivityAnnotation:         restartedAt,
		bean5.DevtronLastActionAnnotation:       bean5.ResourceOperationRolloutRestart,
		bean5.DevtronLastActionAtAnnotation:     restartedAt,
		bean5.DevtronLastActionSourceAnnotation: source,
	}
	if userEmail != "" {
		workloadAnnotations[bean5.DevtronLastChangedByAnnotation] = userEmail
		podTemplateAnnotations[bean5.DevtronLastChangedByAnnotation] = userEmail
	}

	patch := map[string]interface{}{
		"metadata": map[string]interface{}{
			"annotations": workloadAnnotations,
		},
		"spec": map[string]interface{}{
			"template": map[string]interface{}{
				"metadata": map[string]interface{}{
					"annotations": podTemplateAnnotations,
				},
			},
		},
	}
	patchBytes, err := json.Marshal(patch)
	if err != nil {
		return "", err
	}
	return string(patchBytes), nil
}
