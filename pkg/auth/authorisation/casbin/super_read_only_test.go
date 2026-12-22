package casbin

import (
	"testing"

	casbinv2 "github.com/casbin/casbin/v2"
	"github.com/casbin/casbin/v2/model"
)

const testAuthModel = `
[request_definition]
r = sub, res, act, obj

[policy_definition]
p = sub, res, act, obj, eft

[policy_effect]
e = some(where (p.eft == allow)) && !some(where (p.eft == deny))

[role_definition]
g = _, _

[matchers]
m = g(r.sub, p.sub) && matchKeyByPart(r.res, p.res) && matchKeyByPart(r.act, p.act) && matchKeyByPart(r.obj, p.obj)
`

type stubEnforcer struct {
	e *casbinv2.Enforcer
}

func (s *stubEnforcer) Enforce(token, resource, action, resourceItem string) bool {
	ok, err := s.e.Enforce(token, resource, action, resourceItem)
	return err == nil && ok
}

func (s *stubEnforcer) EnforceInBatch(token, resource, action string, vals []string) map[string]bool {
	out := make(map[string]bool, len(vals))
	for _, v := range vals {
		out[v] = s.Enforce(token, resource, action, v)
	}
	return out
}

func (s *stubEnforcer) InvalidateCache(string) bool { return true }
func (s *stubEnforcer) InvalidateCompleteCache()    {}
func (s *stubEnforcer) ReloadPolicy() error         { return nil }
func (s *stubEnforcer) GetCacheDump() string        { return "" }

func TestSuperReadOnlyPolicies(t *testing.T) {
	m, err := model.NewModelFromString(testAuthModel)
	if err != nil {
		t.Fatalf("failed to load model: %v", err)
	}
	enf, err := casbinv2.NewEnforcer(m)
	if err != nil {
		t.Fatalf("failed to create enforcer: %v", err)
	}
	enf.AddFunction("matchKeyByPart", MatchKeyByPartFunc)

	for _, p := range SuperReadOnlyPolicies() {
		if _, err := enf.AddPolicy(string(p.Sub), string(p.Res), string(p.Act), string(p.Obj), "allow"); err != nil {
			t.Fatalf("failed to add policy %+v: %v", p, err)
		}
	}
	// Seed a single-cluster viewer and a super-admin for contrast.
	_, _ = enf.AddPolicy("role:super-admin___", ResourceGlobal, "*", "*", "allow")
	_, _ = enf.AddPolicy("role:clusterView_fa-debug____", "fa-debug/*", ActionGet, "*/*/*", "allow")

	_, _ = enf.AddGroupingPolicy("ro@fieldassist.io", RoleSuperReadOnly)
	_, _ = enf.AddGroupingPolicy("sa@fieldassist.io", "role:super-admin___")
	_, _ = enf.AddGroupingPolicy("debug@fieldassist.io", "role:clusterView_fa-debug____")

	stub := &stubEnforcer{e: enf}

	// Super Read Only MUST be allowed to read resources, pods, logs, helm/argo/flux apps across ALL clusters.
	allowed := [][3]string{
		{"fa-common/devtroncd", ActionGet, "k8sempty/pod/devtron-0"},
		{"bdf-prod/default", ActionGet, "apps/deployment/api"},
		{"brand-new-aks/kube-system", ActionGet, "k8sempty/secret/tls"},
		{ResourceHelmApp, ActionGet, "unassigned/fa-common__devtroncd/devtron"},
		{ResourceArgoApp, ActionGet, "fa-common__argocd/my-app"},
		{ResourceFluxApp, ActionGet, "fa-common__flux-system/my-flux"},
		{ResourceGlobalEnvironment, ActionGet, "fa-common__devtroncd"},
		{ResourceTeam, ActionGet, "unassigned"},
	}
	for _, tc := range allowed {
		if !stub.Enforce("ro@fieldassist.io", tc[0], tc[1], tc[2]) {
			t.Errorf("expected Super Read Only ALLOW for (%s, %s, %s)", tc[0], tc[1], tc[2])
		}
	}

	// Super Read Only MUST BE DENIED all super-admin proxy checks, mutations, terminal, cluster admin, SSO, and user admin.
	denied := [][3]string{
		{ResourceGlobal, ActionGet, "*"},
		{ResourceGlobal, ActionCreate, "*"},
		{ResourceGlobal, ActionUpdate, "*"},
		{ResourceCluster, ActionGet, "fa-common"},
		{ResourceCluster, ActionCreate, "*"},
		{ResourceCluster, ActionUpdate, "fa-common"},
		{ResourceTerminal, ActionExec, "*"},
		{"fa-common/devtroncd", ActionUpdate, "k8sempty/secret/tls"},
		{"fa-common/devtroncd", ActionCreate, "k8sempty/pod/p1"},
		{"fa-common/devtroncd", ActionDelete, "apps/deployment/api"},
		{ResourceHelmApp, ActionUpdate, "unassigned/fa-common__devtroncd/devtron"},
		{ResourceHelmApp, ActionDelete, "unassigned/fa-common__devtroncd/devtron"},
		{ResourceUser, ActionCreate, "*"},
	}
	for _, tc := range denied {
		if stub.Enforce("ro@fieldassist.io", tc[0], tc[1], tc[2]) {
			t.Errorf("expected Super Read Only DENY for (%s, %s, %s)", tc[0], tc[1], tc[2])
		}
	}

	// HasAllClusterReadAccess must be true for Super Admin and Super Read Only, false for single-cluster viewer & unknown user.
	if !HasAllClusterReadAccess(stub, "sa@fieldassist.io") {
		t.Error("expected HasAllClusterReadAccess=true for super-admin")
	}
	if !HasAllClusterReadAccess(stub, "ro@fieldassist.io") {
		t.Error("expected HasAllClusterReadAccess=true for super-read-only")
	}
	if HasAllClusterReadAccess(stub, "debug@fieldassist.io") {
		t.Error("expected HasAllClusterReadAccess=false for single-cluster viewer")
	}
	if HasAllClusterReadAccess(stub, "nobody@fieldassist.io") {
		t.Error("expected HasAllClusterReadAccess=false for user with no roles")
	}
}
