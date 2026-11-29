# Resource Browser accountability metadata research

Scope: backend repository `C:\Users\ritesh\Desktop\Engineering and Devops\devtron` and dashboard source under `devtron/dashboard`. Local paths below are relative to the backend repository root unless stated otherwise. This is research only; this report did not change product source.

**Workspace-state note:** while finalizing this research, the working tree already contained an uncommitted/in-progress implementation touching `api/k8s/application/k8sApplicationRestHandler.go`, `pkg/k8s/bean/bean.go`, untracked `api/k8s/application/resourceActionAnnotations*.go`, and dashboard files under `src/components/v2/appDetails/k8Resource/nodeDetail/`. The report distinguishes that current working-tree state from the older/committed behavior where relevant.

## Executive summary

1. **The restart manifest produced by the dashboard still contains no actor.** It writes only timestamps: `devtron.ai/restartedAt` on the Deployment's own metadata and `devtron.ai/activity` in `spec.template.metadata` (`dashboard/src/components/v2/appDetails/k8Resource/nodeDetail/rolloutRestart.ts:54-77`). The current uncommitted backend helper can enrich rollout-restart updates with actor/action/time in both places (`api/k8s/application/resourceActionAnnotations.go:56-93`), but only when the client-supplied `operation` is exactly `rollout-restart`; without that in-progress change, the old backend actor injection affected only top-level object metadata and never reached Pods.
2. **Kubernetes only propagates workload metadata that is part of the pod template.** To appear on replacement Pods, actor/action/timestamp annotations must be placed in `spec.template.metadata.annotations` (and labels, if ever needed, in `spec.template.metadata.labels`). Parent-object annotations are not copied through owner references.
3. **Annotations are a display convenience, not an audit trail.** They are mutable, can be overwritten by later updates or GitOps reconciliation, and are visible to users who can read the object. Every security-sensitive mutation should also produce a server-side Devtron audit record. Kubernetes Events are supplemental and best-effort, not a durable audit system.
4. **The authoritative actor and timestamp should be generated in the backend.** The frontend clock is not authoritative, and a frontend-supplied actor would be forgeable. The backend already resolves the user ID/email in several handlers and should consistently use that identity.
5. **Direct Resource Browser delete and node operations have audit gaps.** Helm-app resource deletion is audited only when `request.AppIdentifier != nil` (`pkg/k8s/application/k8sApplicationService.go:1266-1285`), while direct cluster-resource deletion normally has no app identifier. Node handlers authenticate the user but do not pass user identity into their service operations.

## Current local behavior

### Resource Browser manifest update and secret editing

- The manifest editor serializes the edited YAML and calls `updateManifestResourceHelmApps` (`dashboard/src/components/v2/appDetails/k8Resource/nodeDetail/NodeDetailTabs/Manifest.component.tsx:434-532`). Secret plaintext input is re-encoded before submission at lines `510-512`.
- The dashboard sends the edited document as `k8sRequest.patch` through `PUT Routes.MANIFEST` (`dashboard/src/components/v2/appDetails/k8Resource/nodeDetail/nodeDetail.api.ts:151-198`).
- The backend resolves the logged-in user ID and email, then merges `devtron.ai/last-changed-by` into only `obj["metadata"]["annotations"]` (`api/k8s/application/k8sApplicationRestHandler.go:438-459`; helper at `api/k8s/application/resourceActionAnnotations.go:66-100`). For an ordinary manifest edit with no operation, there is no action, timestamp, source, or pod-template actor annotation.
- The common update path performs a Kubernetes object `Update` with the supplied object (`pkg/k8s/K8sCommonService.go:173-194`; `vendor/github.com/devtron-labs/common-lib/utils/k8s/K8sUtil.go:1254-1277`).
- Secret values are hidden from users without update access, but object metadata is still returned; the `SecretViewAccess` flag is based on update permission (`api/k8s/application/k8sApplicationRestHandler.go:211-249`). Therefore do not put sensitive data, secret values, or unnecessarily identifying data in annotations.

### Resource Browser rollout restart

- The restart implementation copies the live Deployment, creates a browser timestamp, writes:
  - `metadata.annotations["devtron.ai/restartedAt"] = timestamp`
  - `spec.template.metadata.annotations["devtron.ai/activity"] = timestamp`

  then submits the whole object (`dashboard/src/components/v2/appDetails/k8Resource/nodeDetail/rolloutRestart.ts:54-108`).
- In the current uncommitted dashboard changes, restart also passes the string operation `rollout-restart` (`rolloutRestart.ts:45`, `99-108`). The generic request builder copies that optional client-supplied operation into the JSON body (`nodeDetail.api.ts:151-198`; type at `nodeDetail.type.ts:151-160`), and the backend request bean now has `Operation` (`pkg/k8s/bean/bean.go:27-39`).
- In the current uncommitted backend changes, `UpdateResource` resolves the user email and calls `injectUserActionAnnotations(..., request.Operation, time.Now())` before RBAC dispatch (`api/k8s/application/k8sApplicationRestHandler.go:438-459`). The helper defines `devtron.ai/last-action`, `devtron.ai/last-action-by`, and `devtron.ai/last-action-at` and, for `rollout-restart`, writes them plus restart timestamps at both workload metadata and `spec.template.metadata` (`api/k8s/application/resourceActionAnnotations.go:24-33`, `56-93`; tests at `resourceActionAnnotations_test.go:55-141`).
- That in-progress helper is a useful start but is not yet a complete audit design: the operation string is client-controlled, the helper uses seconds-only `time.RFC3339`, it introduces a parallel actor key (`last-action-by`) rather than reusing canonical actor identity everywhere, it silently omits actor if email lookup fails, and it writes no Devtron DB audit record.
- `RolloutRestartModal` invokes this for one or many deployments (`dashboard/src/components/v2/appDetails/k8Resource/nodeDetail/RolloutRestartModal.tsx:84-103`). Secret-driven restart scans Deployment pod specs for secret references and then uses the same restart path (`dashboard/src/components/v2/appDetails/k8Resource/nodeDetail/rolloutRestart.ts:111-262`; `RolloutRestartModal.tsx:168-255`).
- The Resource Browser detail page exposes restart actions for Deployments and “Restart deployments” for Secrets (`dashboard/src/components/v2/appDetails/k8Resource/nodeDetail/NodeDetail.component.tsx:585-605`, modals at `738-759`). The action menu can also use the enterprise `RBRestartWorkloadModal` (`dashboard/src/components/ResourceBrowser/ResourceList/ResourceBrowserActionMenu.tsx:159-223`, `258-264`). Because that enterprise implementation is outside this repository, verify separately that every bulk/single restart path sends the same operation or uses the same backend-owned restart API; otherwise it can bypass the new enrichment.
- The older app-level `RotatePod` API still patches only `devtron.ai/restartedAt` at workload metadata and `devtron.ai/activity` in pod-template metadata, with no actor (`pkg/k8s/K8sCommonService.go:340-387`; handler at `api/k8s/application/k8sApplicationRestHandler.go:125-165`). This confirms the existing convention but also shows the same accountability gap outside Resource Browser.

### Create/apply/recreate

- Resource Browser “Create Kubernetes Resource” submits raw YAML to the apply API (`dashboard/src/components/ResourceBrowser/ResourceList/CreateResource.tsx:79-90`).
- `ApplyResources` resolves user email and passes it to the service (`api/k8s/application/k8sApplicationRestHandler.go:1000-1025`). The service injects top-level `devtron.ai/last-changed-by` into each manifest before create/update (`pkg/k8s/application/k8sApplicationService.go:781-852`).
- The Helm “recreate missing resource” path also resolves email (`api/k8s/application/k8sApplicationRestHandler.go:398-437`) and injects the same top-level annotation into the desired manifest (`pkg/k8s/application/k8sApplicationService.go:1203-1264`).
- These paths do not record action or timestamp and do not appear to write a Devtron audit record.

### Delete

- Resource Browser delete submits cluster/GVK/namespace/name plus `forceDelete` (`dashboard/src/components/ResourceBrowser/ResourceList/DeleteResourcePopup.tsx:42-56`).
- The backend delete handler obtains `userId` and calls `DeleteResourceWithAudit` (`api/k8s/application/k8sApplicationRestHandler.go:502-555`).
- However, `DeleteResourceWithAudit` writes history only when `request.AppIdentifier != nil` (`pkg/k8s/application/k8sApplicationService.go:1266-1285`). Direct Resource Browser deletes are cluster-resource requests, so they generally bypass this app-oriented audit record. Node deletion uses the common delete path without audit (`pkg/k8s/capacity/k8sCapacityService.go:582-607`).
- The existing DB model is app-centric but does include actor/time through embedded audit fields, resource identity, action type, and force-delete (`pkg/kubernetesResourceAuditLogs/repository/kubernetesResourceHistoryRepo.go:25-39`; `pkg/sql/UtilStructs.go:23-33`; writer at `pkg/kubernetesResourceAuditLogs/kubernetesResourceHistoryService.go:88-115`).

### Node operations

- Node routes cover update manifest, delete, cordon/uncordon, drain, and edit taints (`api/k8s/capacity/k8sCapacityRouter.go:49-65`). Dashboard menus and modals call those APIs (`dashboard/src/components/ResourceBrowser/ResourceList/NodeActionsMenu.tsx:115-180`; examples at `dashboard/src/components/ClusterNodes/NodeActions/CordonNodeModal.tsx:45-70`, `DrainNodeModal.tsx:52-73`, `EditTaintsModal.tsx:126-157`, `DeleteNodeModal.tsx:36-45`).
- Each backend handler validates the logged-in user, but the service methods receive no user identity and write no accountability metadata or audit record (`api/k8s/capacity/k8sCapacityRestHandler.go:301-457`; `pkg/k8s/capacity/k8sCapacityService.go:561-706`).

### Scale/hibernate/start/stop and ephemeral containers

- I did not find a direct scale, start, or stop action in the Resource Browser action menus. Scaling exists in application details as scale-down/restore backed by hibernate/unhibernate APIs (`dashboard/src/components/v2/appDetails/sourceInfo/scaleWorkloads/ScaleWorkloadsModal.component.tsx:301-352`; service at `dashboard/src/components/v2/appDetails/sourceInfo/scaleWorkloads/scaleWorkloadsModal.service.ts:23-31`).
- The hibernate handlers do not resolve or pass the acting user (`api/helm-app/HelmAppRestHandler.go:179-270`, `272-353`). Hibernation state itself uses `hibernator.devtron.ai/replicas` (`vendor/github.com/devtron-labs/common-lib/utils/k8s/commonBean/bean.go:145`; detection at `vendor/github.com/devtron-labs/common-lib/utils/k8sObjectsUtil/ResourceTreeUtil.go:181-197`).
- Devtron-app pipeline start/stop is a different adjacent surface, not a Resource Browser action: routes exist at `api/router/app/pipeline/trigger/PipelineTriggerRouter.go:58-64`; the handler captures user ID/email into user metadata (`api/restHandler/app/pipeline/trigger/PipelineTriggerRestHandler.go:240-301`) and `StopStartApp` passes that metadata into a manual CD trigger (`pkg/deployment/deployedApp/DeployedAppService.go:72-137`). RotatePods on this pipeline surface captures user metadata in the handler but does not pass it into `k8sCommonService.RotatePods` (`DeployedAppService.go:139-167`), so object-level restart attribution is still absent there.
- Ephemeral container create/terminate handlers do capture user ID (`api/k8s/application/k8sApplicationRestHandler.go:1043-1154`), and the service already writes DB audit records for create/terminate (`pkg/k8s/application/k8sApplicationService.go:891-998`, `1039-1142`). Terminal access is also audited (`pkg/terminal/terminalSesion.go:713-727`).

## Why workload metadata is not enough when viewing a Pod

A Deployment and its Pods are separate API objects. The Deployment controller uses the Deployment's pod template; ReplicaSets then create/delete Pods using that template. Kubernetes documents that a ReplicaSet's pod template specifies the data of new Pods and that, when it needs new Pods, it uses its pod template. The Deployment API likewise says `spec.template` “describes the pods that will be created,” and `PodTemplateSpec` is “the data a pod should have when created from a template.”

Consequently:

- `deployment.metadata.annotations` are annotations of the Deployment object only.
- `deployment.spec.template.metadata.annotations` are part of the template used for new Pods.
- Updating the template does not retroactively rewrite the metadata of already-running Pod objects. The workload controller observes the template change and creates replacement Pods; only those newly created Pods receive the new template annotations.
- `ownerReferences` express ownership/garbage-collection relationships; they are not a metadata-inheritance mechanism.
- The downward API is unrelated here: it exposes selected Pod/container fields to processes inside the container; it does not copy parent-object annotations into Pods.

Therefore a backend-injected `devtron.ai/last-changed-by` placed only on the Deployment metadata cannot appear in the new Pod manifest. In the older/committed behavior the template receives only the ambiguously named `devtron.ai/activity` timestamp, so a Pod can show “something happened at this time” but not the actor or action. The uncommitted helper addresses this only for requests explicitly marked `rollout-restart`.

## Recommended minimal schema

Use annotations, not labels. Prefer one canonical actor key. Because `devtron.ai/last-changed-by` is already emitted by update/apply/recreate paths and is displayed by the manifest editor (`dashboard/src/components/v2/appDetails/k8Resource/nodeDetail/NodeDetailTabs/Manifest.component.tsx:739-755`), reuse it for restart too rather than letting a parallel actor key diverge. If the in-progress `devtron.ai/last-action-by` key is retained, it should be a temporary duplicate/alias with exactly the same value, not a second source of truth.

| Annotation | Required? | Example/value | Purpose |
|---|---:|---|---|
| `devtron.ai/last-changed-by` | Yes | existing user email, or preferably an opaque/stable user principal if email exposure is undesirable | Canonical actor; backward-compatible with current injection and UI |
| `devtron.ai/last-action` | Yes | bounded enum such as `rollout-restart`, `apply`, `update-manifest`, `cordon`, `drain` | Machine-readable action |
| `devtron.ai/last-action-at` | Yes | RFC3339Nano UTC, generated server-side | Timestamp; aligns with the in-progress helper's naming |
| `devtron.ai/last-action-source` | Recommended | bounded enum such as `resource-browser`, `application-details`, `api` | Origin of the action |
| `devtron.ai/audit-id` | Optional | Devtron audit-record UUID/ID | Safe pointer to authoritative details |
| `devtron.ai/last-action-reason` | Optional | short user-supplied reason, if product requires it | Human context; never required and never a secret/free-form dump |
| `devtron.ai/last-action-by` | Avoid/optional alias | same value as `last-changed-by` | Present in the in-progress helper; consolidate or keep only as a compatibility alias |

For rollout restart specifically, write the first four keys both:

1. on the workload's top-level `metadata.annotations`, so the workload explains its last restart; and
2. on `spec.template.metadata.annotations`, so newly created Pods carry the same actor/action/time/source.

Keep restart compatibility during migration:

- `devtron.ai/restartedAt`: restart-specific timestamp, same value as `last-action-at`.
- `devtron.ai/activity`: legacy alias because existing Devtron code already writes it; deprecate after consumers migrate. Its name does not communicate “restart” or “timestamp.”
- Optionally also write the Kubernetes-documented `kubectl.kubernetes.io/restartedAt` with the same value for ecosystem familiarity, but only if the duplication is considered worthwhile.

Example resulting Pod annotations:

```yaml
metadata:
  annotations:
    devtron.ai/last-changed-by: user@example.com
    devtron.ai/last-action: rollout-restart
    devtron.ai/last-action-at: "2026-01-01T12:34:56.123456789Z"
    devtron.ai/last-action-source: resource-browser
    devtron.ai/restartedAt: "2026-01-01T12:34:56.123456789Z"
    devtron.ai/activity: "2026-01-01T12:34:56.123456789Z" # legacy migration alias
```

Use high-resolution UTC time. The restart mechanism relies on a changed template value; a seconds-only timestamp can fail to create a diff for two restarts in the same second.

## Ranked actions needing accountability

| Rank | Action | Are object annotations appropriate? | Recommended authoritative record |
|---:|---|---|---|
| 1 | Rollout restart: single, bulk, secret-triggered; also app-level RotatePods | **Yes.** This action intentionally changes pod template metadata and creates replacement Pods, so template annotations are exactly appropriate. Add actor/action/time/source. | Devtron DB audit per target workload. The in-progress RB restart annotations are not an audit record; app-level RotatePods still lacks actor capture. |
| 2 | Delete/force-delete resources and nodes | **No practical object annotation** after deletion. Do not rely on annotations. | Devtron DB audit is essential. Include force flag, GVK, namespace/name, cluster, user, timestamp, result. Kubernetes Events may supplement but are best-effort. Existing direct-RB and node-delete paths are gaps. |
| 3 | Manifest update/edit, including Secret edits | **Yes, limited metadata.** Top-level actor/action/time is useful because the object persists. Do not automatically mirror every edit into pod template; unrelated template injection can trigger rollout. | DB audit with before/after reference or sanitized diff. Never record secret values. Existing actor injection is partial. |
| 4 | Apply/create/recreate resources | **Yes.** Top-level actor/action/time is useful on persisted objects. Existing apply/recreate already inject actor. | DB audit per applied object, including whether create or update and errors. |
| 5 | Node cordon/uncordon/edit taints/edit node manifest | **Maybe.** The Node persists, so a small last-action annotation can help, but it is cluster-visible and mutable. | DB audit should be primary because these are high-impact node operations. User ID is currently available in handlers but not propagated. |
| 6 | Node drain | **Weak fit.** A node-level annotation can say a drain started, but cannot represent all pod evictions/deletions or completion. Never encode affected-pod lists in annotations. | DB audit for the drain request plus individual Kubernetes/API audit records for evictions/deletions. |
| 7 | Hibernate/scale-down/restore/unhibernate | **Mostly no for pod template.** Do not write template metadata merely for accountability because that can cause an unnecessary rollout. A top-level workload annotation is acceptable for last scaling action. | DB audit with target replicas/hibernation state. These are application-detail actions, not direct RB actions today. |
| 8 | Ephemeral container create/terminate/access | Annotations are optional and probably unnecessary. | DB audit is already implemented and is the right mechanism because these are security-sensitive interactive/debug actions. |
| 9 | Terminal, logs, manifest/secret viewing, secret-reference scanning | **Never mutate objects** to record reads/searches. | Security/audit logs or DB access audit only where policy requires. Secret data access is especially sensitive. |

## Security, privacy, and cardinality cautions

- **Annotations are readable with the object.** Devtron already distinguishes secret-data visibility from update permission, but annotations are metadata. If read RBAC is broader than update RBAC, embedding email addresses can disclose organizational identity information to a wider audience. Prefer a user ID/opaque principal in cluster metadata and resolve it to a display name only inside Devtron after authorization. If compatibility requires retaining email in `last-changed-by`, make that an explicit privacy decision.
- **Annotations are not tamper-evident.** Anyone or any controller with update access can overwrite them. Treat them as hints for operators; use DB/audit logs for investigations.
- **Labels are the wrong place for actor/timestamps.** Labels are intended for identifying, grouping, and selecting objects. Actor emails, timestamps, reasons, and audit IDs are high-cardinality/non-identifying data. Label values are also constrained to 63 characters and a narrow character set. Changing pod-template labels can affect selectors, Services, adoption by controllers, and rollout behavior.
- **Do not store secrets or sensitive free text.** Never copy secret values, tokens, environment variables, full manifests, or user-entered arbitrary text into annotations. If a reason is supported, bound its length, warn users not to enter secrets, and consider storing only an audit ID in the object.
- **Control cardinality through bounded vocabularies.** `last-action` and `last-action-source` should be enums. Reusing the same keys means later operations overwrite earlier values rather than multiplying keys. Avoid per-action unique keys.
- **Object size and reconciliation matter.** Annotations are stored in etcd with the object. Keep them small. GitOps/Helm reconciliation may remove or overwrite imperatively added annotations, so DB audit must not depend on them.
- **Kubernetes audit logs alone are insufficient for Devtron-user attribution.** The backend builds cluster clients from stored cluster configuration (`pkg/k8s/K8sCommonService.go:323-337`) rather than impersonating the end user in the paths inspected. The kube-apiserver may therefore record Devtron's cluster credential as the authenticated client, not the Devtron console user. Devtron must preserve end-user attribution itself.

## External primary sources

- Kubernetes Annotations: annotations attach arbitrary non-identifying metadata and are not used to identify/select objects: https://kubernetes.io/docs/concepts/overview/working-with-objects/annotations/
- Kubernetes Labels and Selectors: labels are identifying attributes used for organization/selection; non-identifying information should use annotations; syntax limits: https://kubernetes.io/docs/concepts/overview/working-with-objects/labels/
- Deployment concept and pod-template behavior: https://kubernetes.io/docs/concepts/workloads/controllers/deployment/
- Deployment API: `spec.template` describes the Pods that will be created: https://kubernetes.io/docs/reference/kubernetes-api/workload-resources/deployment-v1/#DeploymentSpec
- PodTemplate API: `PodTemplateSpec` is the data a Pod should have when created from a template: https://kubernetes.io/docs/reference/kubernetes-api/workload-resources/pod-template-v1/#PodTemplateSpec
- ReplicaSet concept: new Pods are created from the ReplicaSet's pod template; Pods are linked through owner references: https://kubernetes.io/docs/concepts/workloads/controllers/replicaset/
- Owners/dependents and owner references: https://kubernetes.io/docs/concepts/architecture/garbage-collection/
- Downward API: exposes selected Pod/container fields inside containers; it is not parent-metadata inheritance: https://kubernetes.io/docs/concepts/workloads/pods/downward-api/
- Well-known `kubectl.kubernetes.io/restartedAt` annotation: rollout restart patches template metadata; setting it directly on a Pod has no restart side effect: https://kubernetes.io/docs/reference/labels-annotations-taints/
- kubectl implementation writing `kubectl.kubernetes.io/restartedAt` into `Spec.Template.ObjectMeta.Annotations`: https://github.com/kubernetes/kubectl/blob/master/pkg/polymorphichelpers/objectrestarter.go
- Kubernetes auditing: chronological security-relevant records answering what/when/who/on what/where: https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/
- Kubernetes audit event API fields, including authenticated user, impersonated user, object reference, verb, and timestamps: https://kubernetes.io/docs/reference/config-api/apiserver-audit.v1/
- Kubernetes Event API: Events are best-effort supplemental data with limited retention, not an audit trail: https://kubernetes.io/docs/reference/kubernetes-api/cluster-resources/event-v1/
- Kubernetes Secret security cautions and least-privilege access: https://kubernetes.io/docs/concepts/configuration/secret/

## Implementation implications for a follow-up change

1. Prefer a backend-owned restart operation or backend detection/enrichment of restart updates. Do not trust frontend-supplied actor, browser time, or an arbitrary client-supplied `operation` string. If the current in-progress `operation` field is retained, validate it against a server-side allowlist and verify that the target object/GVK and patch shape are actually a rollout restart.
2. Write the generic accountability keys server-side into both workload metadata and pod-template metadata for restart only. Use RFC3339Nano rather than seconds-only `time.RFC3339`, and decide how to handle missing user identity instead of silently writing actorless restart metadata.
3. Consolidate actor keys before exposing the schema broadly: prefer canonical `devtron.ai/last-changed-by`; if `devtron.ai/last-action-by` has already been consumed, keep it only as a duplicate compatibility alias.
4. Extend/create a Devtron audit model that supports direct cluster resources and cluster-scoped node operations; the current `kubernetes_resource_history` shape is app-centric and does not cover all Resource Browser mutations.
5. Record bounded action, source, user ID, timestamp, cluster, GVK, namespace/name, force/options, result/error, and an audit ID. Return or reference that audit ID in annotations when useful.
6. Keep annotations small, non-secret, and display-oriented; use DB/audit logs as authoritative evidence.

## Implementation decisions after research

The follow-up implementation adopts the research recommendations as follows:

- Uses canonical `devtron.ai/last-changed-by` as the only actor key; the parallel `devtron.ai/last-action-by` key is not emitted.
- Uses server-generated UTC `time.RFC3339Nano` values for `devtron.ai/last-action-at`, `devtron.ai/restartedAt`, and the legacy `devtron.ai/activity` alias.
- Writes `devtron.ai/last-action`, `devtron.ai/last-action-at`, `devtron.ai/last-action-source`, `devtron.ai/last-changed-by`, and `devtron.ai/restartedAt` to both workload metadata and pod-template metadata for rollout restarts. The legacy `devtron.ai/activity` alias is retained in pod-template metadata.
- Treats `rollout-restart` as a bounded server-side operation value. The backend rejects unsupported operation values, non-workload kinds, mismatched object/resource identifiers, missing pod templates, and restart requests for which the authenticated user cannot be resolved.
- Derives `resource-browser` versus `application-details`/`api` source metadata on the backend rather than trusting a frontend-supplied source string.
- Applies the same pod-visible metadata to the older app-level `RotatePods` implementation, covering Helm/application restart paths in addition to the Resource Browser complete-manifest restart flow.
- Surfaces the annotations in the manifest UI as “Last action” in addition to the existing “Last changed by” line, so replacement Pods expose the restart actor, action, time, and source without requiring users to inspect raw YAML.

Remaining gaps intentionally not closed by the first implementation:

- Object annotations are still mutable display metadata, not authoritative audit evidence.
- Direct Resource Browser delete/force-delete, node delete/cordon/drain/taint operations, ordinary create/apply/update operations, and bulk enterprise restart paths need a durable Devtron audit model independent of the app-centric `kubernetes_resource_history` flow.
- The enterprise-only bulk restart frontend is not present in this OSS checkout. If it does not use the backend `RotatePods` paths or the validated `operation: rollout-restart` update flow, it must be updated separately before it can be considered covered.
