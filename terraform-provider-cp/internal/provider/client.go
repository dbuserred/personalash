package provider

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Client calls the management API. Every change carries an idempotency key, so retries of
// throttled (429) or unavailable (503) requests never start work twice.
type Client struct {
	URL        string
	Token      string
	APIVersion string
	HTTP       *http.Client
}

// APIError is a refusal as the API returns it: code, scope, reason and next step.
type APIError struct {
	Status   int
	Code     string
	Message  string
	NextStep string
}

func (e *APIError) Error() string {
	s := fmt.Sprintf("%d %s: %s", e.Status, e.Code, e.Message)
	if e.NextStep != "" {
		s += " (next step: " + e.NextStep + ")"
	}
	return s
}

func IsNotFound(err error) bool {
	e, ok := err.(*APIError)
	return ok && e.Status == http.StatusNotFound
}

func newKey() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// Do sends one request and decodes the JSON reply into out (if not nil).
func (c *Client) Do(ctx context.Context, method, path string, body any, out any) error {
	var raw []byte
	if body != nil {
		var err error
		if raw, err = json.Marshal(body); err != nil {
			return err
		}
	}
	key := newKey()
	for attempt := 0; ; attempt++ {
		req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(c.URL, "/")+path, bytes.NewReader(raw))
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+c.Token)
		req.Header.Set("X-Client", "iac")
		req.Header.Set("User-Agent", "terraform-provider-cp")
		if c.APIVersion != "" {
			req.Header.Set("CP-API-Version", c.APIVersion)
		}
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if method != http.MethodGet {
			req.Header.Set("Idempotency-Key", key)
		}
		resp, err := c.HTTP.Do(req)
		if err != nil {
			if attempt < 5 {
				time.Sleep(time.Duration(200*(1<<attempt)) * time.Millisecond)
				continue
			}
			return err
		}
		data, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if (resp.StatusCode == 429 || resp.StatusCode == 503) && attempt < 5 {
			wait := time.Duration(200*(1<<attempt)) * time.Millisecond
			if s, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil {
				wait = time.Duration(s) * time.Second
			}
			time.Sleep(wait)
			continue
		}
		if resp.StatusCode >= 400 {
			var e struct {
				Error struct {
					Code     string `json:"code"`
					Message  string `json:"message"`
					NextStep string `json:"next_step"`
				} `json:"error"`
			}
			_ = json.Unmarshal(data, &e)
			return &APIError{Status: resp.StatusCode, Code: e.Error.Code, Message: e.Error.Message, NextStep: e.Error.NextStep}
		}
		if out != nil && len(data) > 0 {
			return json.Unmarshal(data, out)
		}
		return nil
	}
}

type Operation struct {
	ID      string         `json:"id"`
	State   string         `json:"state"`
	Result  map[string]any `json:"result"`
	Failure *struct {
		Class    string `json:"class"`
		Reason   string `json:"reason"`
		NextStep string `json:"next_step"`
	} `json:"failure"`
}

// Wait polls an operation until it finishes.
func (c *Client) Wait(ctx context.Context, opID string) (*Operation, error) {
	for {
		var op Operation
		if err := c.Do(ctx, http.MethodGet, "/v1/operations/"+opID, nil, &op); err != nil {
			return nil, err
		}
		switch op.State {
		case "succeeded":
			return &op, nil
		case "failed", "cancelled":
			msg := "operation " + opID + " " + op.State
			if op.Failure != nil {
				msg += ": " + op.Failure.Reason
				if op.Failure.NextStep != "" {
					msg += " (next step: " + op.Failure.NextStep + ")"
				}
			}
			return &op, fmt.Errorf("%s", msg)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
}
