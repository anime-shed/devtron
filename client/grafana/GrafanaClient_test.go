package grafana

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"testing"

	"go.uber.org/zap"
)

func newTestClient(serverURL string) *GrafanaClientImpl {
	return &GrafanaClientImpl{
		logger: zap.NewNop().Sugar(),
		client: serverURLHTTPClient(),
		config: &GrafanaClientConfig{
			GrafanaUsername: "admin",
			GrafanaPassword: "secret",
			GrafanaOrgId:    2,
			DestinationURL:  serverURL + GrafanaPath,
		},
	}
}

func serverURLHTTPClient() *http.Client {
	return &http.Client{}
}

func assertGrafanaAuth(t *testing.T, r *http.Request) {
	t.Helper()
	expectedAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("admin:secret"))
	if got := r.Header.Get("Authorization"); got != expectedAuth {
		t.Fatalf("expected grafana basic auth header, got %q", got)
	}
	if got := r.Header.Get("X-Grafana-Org-Id"); got != "2" {
		t.Fatalf("expected grafana org header 2, got %q", got)
	}
}

func TestGetDatasourceUsesListAPIAndReturnsUID(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != GrafanaPath+PromDatasource {
			t.Fatalf("expected datasource list path, got %q", r.URL.Path)
		}
		assertGrafanaAuth(t, r)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[{"id":5,"uid":"test-uid","name":"Prometheus-test","type":"prometheus"}]`))
	}))
	defer server.Close()

	client := newTestClient(server.URL)
	datasource, err := client.GetDatasource(5)
	if err != nil {
		t.Fatalf("expected datasource lookup to succeed: %v", err)
	}
	if datasource.Uid != "test-uid" {
		t.Fatalf("expected datasource uid test-uid, got %q", datasource.Uid)
	}
}

func TestCreateDatasourceUsesGrafanaSubpathAndJSONBody(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Fatalf("expected POST, got %s", r.Method)
		}
		if r.URL.Path != GrafanaPath+AddPromDatasource {
			t.Fatalf("expected datasource create path, got %q", r.URL.Path)
		}
		assertGrafanaAuth(t, r)
		if got := r.Header.Get("Content-Type"); got != "application/json" {
			t.Fatalf("expected json content type, got %q", got)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":5,"message":"Datasource added","name":"Prometheus-test"}`))
	}))
	defer server.Close()

	client := newTestClient(server.URL)
	response, err := client.CreateDatasource(CreateDatasourceRequest{Name: "Prometheus-test", Type: "prometheus", Access: "proxy"})
	if err != nil {
		t.Fatalf("expected datasource creation to succeed: %v", err)
	}
	if response.Id != 5 {
		t.Fatalf("expected datasource id 5, got %d", response.Id)
	}
}

func TestUpdateDatasourceUsesUidEndpointWhenAvailable(t *testing.T) {
	requests := make([]string, 0, 2)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests = append(requests, r.Method+" "+r.URL.Path)
		assertGrafanaAuth(t, r)
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte(`[{"id":5,"uid":"test-uid","name":"Prometheus-test","type":"prometheus"}]`))
			return
		}
		_, _ = w.Write([]byte(`{"id":5,"message":"Datasource updated","name":"Prometheus-test"}`))
	}))
	defer server.Close()

	client := newTestClient(server.URL)
	_, err := client.UpdateDatasource(UpdateDatasourceRequest{Id: 5, Name: "Prometheus-test", Type: "prometheus", Access: "proxy"}, 5)
	if err != nil {
		t.Fatalf("expected datasource update to succeed: %v", err)
	}
	if len(requests) != 2 || requests[1] != "PUT "+GrafanaPath+DatasourceByUid[:len(DatasourceByUid)-2]+"test-uid" {
		t.Fatalf("expected uid update request, got %#v", requests)
	}
}
