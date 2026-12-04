package job_handlers

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"ManScan/server/internal/model/entity"
)

func TestEIPClientConfiguration(t *testing.T) {
	for _, endpoint := range []string{"", "ftp://example.test" + eipAPIPath, "http://user:password@example.test" + eipAPIPath, "http://example.test/wrong", "http://example.test" + eipAPIPath + "?token=test", "http://example.test" + eipAPIPath + "#fragment"} {
		if _, err := newEIPClient(endpoint, "test-token"); err == nil {
			t.Errorf("accepted invalid endpoint %q", endpoint)
		}
	}
	for _, token := range []string{"", " ", "test\r\nheader"} {
		if _, err := newEIPClient("https://example.test"+eipAPIPath, token); err == nil {
			t.Fatal("accepted invalid token")
		}
	}
	h := NewEIPSyncHandler("http://example.test/", nil, nil, nil)
	for _, config := range []string{"{}", " { } ", ""} {
		if err := h.Validate([]byte(config)); err != nil {
			t.Fatal(err)
		}
	}
	for _, config := range []string{"null", "[]", "{", "{\"token\":\"test-token\"}", "{\"endpoint\":\"http://example.test\"}"} {
		if err := h.Validate([]byte(config)); err == nil {
			t.Errorf("accepted config %s", config)
		}
	}
}

func TestEIPClientRejectsRedirectWithoutForwardingToken(t *testing.T) {
	client, err := newEIPClient("https://example.test"+eipAPIPath, "test-token")
	if err != nil {
		t.Fatal(err)
	}
	requests := 0
	client.httpClient.Transport = eipRoundTripper(func(req *http.Request) (*http.Response, error) {
		requests++
		if req.URL.Host != "example.test" {
			t.Fatal("followed redirect")
		}
		resp := eipResponse("", http.StatusTemporaryRedirect)
		resp.Header.Set("Location", "https://redirect.example.test"+eipAPIPath)
		return resp, nil
	})
	if _, err := client.list(context.Background(), 1); err == nil {
		t.Fatal("accepted redirect as success")
	}
	if requests != 1 {
		t.Fatalf("requests=%d", requests)
	}
}

func TestEIPClientNetworkFailureDoesNotExposeDetails(t *testing.T) {
	client, err := newEIPClient("https://example.test"+eipAPIPath, "test-token")
	if err != nil {
		t.Fatal(err)
	}
	client.httpClient.Transport = eipRoundTripper(func(*http.Request) (*http.Response, error) { return nil, errors.New("upstream test-token") })
	_, err = client.list(context.Background(), 1)
	if err == nil || strings.Contains(err.Error(), "test-token") {
		t.Fatalf("unexpected error %v", err)
	}
}

func TestEIPSyncDatabaseConfigurationIgnoresEnvironment(t *testing.T) {
	t.Setenv("MANSCAN_EIP_API_URL", "https://unrelated.example.test"+eipAPIPath)
	t.Setenv("MANSCAN_EIP_API_TOKEN", "test-env-token")
	h, _ := newEIPTestHandler(t, func(req *http.Request) (*http.Response, error) {
		return eipResponse(eipPageJSON(t, 1, 500, 0), 200), nil
	})
	factory := h.clientFn
	h.clientFn = func(endpoint, token string) (*eipClient, error) {
		if endpoint != "http://example.test"+eipAPIPath || token != "test-managed-key" {
			t.Fatal("database key and configured platform not passed to client")
		}
		return factory(endpoint, token)
	}
	if err := h.Execute(context.Background(), eipTestJob(), entity.ScheduledJobRun{}, nil); err != nil {
		t.Fatal(err)
	}
}
