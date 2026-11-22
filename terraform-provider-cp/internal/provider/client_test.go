package provider

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestRetriesThrottlingWithTheSameIdempotencyKey(t *testing.T) {
	var calls int32
	keys := map[string]bool{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		keys[r.Header.Get("Idempotency-Key")] = true
		if r.Header.Get("X-Client") != "iac" || r.Header.Get("Authorization") != "Bearer tok" {
			t.Errorf("missing client or auth headers: %v", r.Header)
		}
		if atomic.AddInt32(&calls, 1) < 3 {
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(429)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
	}))
	defer srv.Close()
	c := &Client{URL: srv.URL, Token: "tok", HTTP: srv.Client()}
	var out map[string]any
	if err := c.Do(context.Background(), http.MethodPost, "/v1/projects", map[string]any{"name": "x"}, &out); err != nil {
		t.Fatal(err)
	}
	if calls != 3 || len(keys) != 1 || out["ok"] != true {
		t.Fatalf("calls=%d keys=%d out=%v", calls, len(keys), out)
	}
}

func TestRefusalsCarryCodeAndNextStep(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(404)
		_, _ = w.Write([]byte(`{"error":{"code":"not_found","message":"not found","next_step":"Check the ID."}}`))
	}))
	defer srv.Close()
	c := &Client{URL: srv.URL, Token: "tok", HTTP: srv.Client()}
	err := c.Do(context.Background(), http.MethodGet, "/v1/projects/prj_x", nil, nil)
	if !IsNotFound(err) || err.(*APIError).NextStep != "Check the ID." {
		t.Fatalf("got %v", err)
	}
}

func TestWaitReportsFailureReasonAndNextStep(t *testing.T) {
	var n int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		state := "running"
		if atomic.AddInt32(&n, 1) > 1 {
			state = "failed"
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "op_1", "state": state,
			"failure": map[string]any{"class": "capacity", "reason": "no capacity", "next_step": "Retry later."}})
	}))
	defer srv.Close()
	c := &Client{URL: srv.URL, Token: "tok", HTTP: srv.Client()}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := c.Wait(ctx, "op_1")
	if err == nil || err.Error() != "operation op_1 failed: no capacity (next step: Retry later.)" {
		t.Fatalf("got %v", err)
	}
}
