package monitoring

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
)

type transportFunc func(*http.Request) (*http.Response, error)

func (f transportFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func dependencyByName(t *testing.T, d *Dependencies, name string) Dependency {
	t.Helper()
	for _, item := range d.Snapshot() {
		if item.Name == name {
			return item
		}
	}
	t.Fatal("missing dependency")
	return Dependency{}
}

func TestDependenciesRealCallsAndNoSecrets(t *testing.T) {
	d := NewDependencies()
	calls := 0
	base := transportFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.Header.Get("Cookie") != "session=fictional-secret" {
			t.Fatal("transport headers modified")
		}
		switch calls {
		case 2:
			return nil, errors.New("secret URL and request details")
		case 3:
			return &http.Response{StatusCode: 503, Body: io.NopCloser(strings.NewReader("private body"))}, nil
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"status":422}`))}, nil
	})
	observed := ObserveTransport([]*Dependencies{d}, "soc", base)
	for i := 0; i < 3; i++ {
		req, err := http.NewRequestWithContext(context.Background(), "POST", "https://soc.example.test/private?token=fictional-secret", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Cookie", "session=fictional-secret")
		resp, err := observed.RoundTrip(req)
		if err == nil {
			if dependencyByName(t, d, "soc").InFlight != 1 {
				t.Fatal("missing active request")
			}
			if _, err := io.ReadAll(resp.Body); err != nil {
				t.Fatal(err)
			}
			if err := resp.Body.Close(); err != nil {
				t.Fatal(err)
			}
			if err := resp.Body.Close(); err != nil {
				t.Fatal(err)
			}
		}
	}
	result := dependencyByName(t, d, "soc")
	if result.Requests != 3 || result.Failures != 2 || result.InFlight != 0 || result.LastSuccessAt == nil || result.Status != "failed" || *result.LastHTTPStatus != 503 {
		t.Fatalf("stats=%+v", result)
	}
	if result.FailurePercent < 66 || result.FailurePercent > 67 {
		t.Fatal("incorrect failure percentage")
	}
	raw, err := json.Marshal(d.Snapshot())
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"private", "secret", "example.test"} {
		if strings.Contains(string(raw), secret) {
			t.Fatal("sensitive data exposed")
		}
	}
	if dependencyByName(t, d, "feishu").Status != "unobserved" {
		t.Fatal("unused dependency marked healthy")
	}
}

func TestDependenciesConcurrentSnapshots(t *testing.T) {
	d := NewDependencies()
	base := transportFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 204, Body: http.NoBody}, nil
	})
	observed := ObserveTransport([]*Dependencies{d}, "feishu", base)
	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req, err := http.NewRequest("POST", "https://service.example.test", nil)
			if err != nil {
				t.Error(err)
				return
			}
			resp, err := observed.RoundTrip(req)
			if err != nil {
				t.Error(err)
				return
			}
			if err := resp.Body.Close(); err != nil {
				t.Error(err)
			}
			_ = d.Snapshot()
		}()
	}
	wg.Wait()
	if result := dependencyByName(t, d, "feishu"); result.Requests != 100 || result.Failures != 0 || result.InFlight != 0 {
		t.Fatalf("stats=%+v", result)
	}
}

type badBody struct{}

func (badBody) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }
func (badBody) Close() error             { return nil }
func TestDependenciesBodyFailure(t *testing.T) {
	d := NewDependencies()
	base := transportFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: badBody{}}, nil
	})
	req, err := http.NewRequest("GET", "https://service.example.test", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := ObserveTransport([]*Dependencies{d}, "ai_force", base).RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadAll(resp.Body); err == nil {
		t.Fatal("read failure lost")
	}
	if err := resp.Body.Close(); err != nil {
		t.Fatal(err)
	}
	if dependencyByName(t, d, "ai_force").Failures != 1 {
		t.Fatal("body failure not counted")
	}
}
