package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/andrebq/taskman/internal/auth"
	"github.com/andrebq/taskman/runner"
)

const (
	maxResponseSize = 16 << 20
	// tokenRefreshMargin makes the client get a new access token before
	// the old one expires.
	tokenRefreshMargin = 30 * time.Second
)

// statusError is a response from the API with a status that is not 2xx.
type statusError struct {
	Method string
	Path   string
	Status int
	Code   string
}

func (e *statusError) Error() string {
	if e.Code == "" {
		return fmt.Sprintf("agent: %s %s returned HTTP %d", e.Method, e.Path, e.Status)
	}
	return fmt.Sprintf("agent: %s %s returned HTTP %d: %s", e.Method, e.Path, e.Status, e.Code)
}

// permanent tells if a retry of the same request cannot succeed.
func permanent(err error) bool {
	var se *statusError
	if !errors.As(err, &se) {
		return false
	}
	switch se.Status {
	case http.StatusRequestTimeout, http.StatusTooManyRequests:
		return false
	}
	return se.Status >= 400 && se.Status < 500
}

// apiClient calls the API in package api. It gets access tokens from the
// token endpoint and keeps them until they expire.
type apiClient struct {
	baseURL string
	auth    *auth.Client
	scopes  []string
	http    *http.Client

	mu     sync.Mutex
	token  string
	expiry time.Time // zero means that the server did not send expires_in
}

func (c *apiClient) ListTasks(ctx context.Context) ([]runner.TaskDef, error) {
	data, err := c.do(ctx, http.MethodGet, "/tasks", nil)
	if err != nil {
		return nil, err
	}
	var list struct {
		Tasks []runner.TaskDef `json:"tasks"`
	}
	if err := json.Unmarshal(data, &list); err != nil {
		return nil, fmt.Errorf("agent: bad task list: %w", err)
	}
	return list.Tasks, nil
}

func (c *apiClient) UploadOutput(ctx context.Context, out *runner.TaskOutput) error {
	body, err := json.Marshal(out)
	if err != nil {
		return err
	}
	_, err = c.do(ctx, http.MethodPost, fmt.Sprintf("/tasks/%s/output", url.PathEscape(out.TaskID)), body)
	return err
}

// do sends a request with an access token. If the API rejects the token, do
// gets a new token and sends the request one more time.
func (c *apiClient) do(ctx context.Context, method, path string, body []byte) ([]byte, error) {
	for attempt := 0; ; attempt++ {
		token, err := c.accessToken(ctx)
		if err != nil {
			return nil, err
		}
		var reqBody io.Reader = http.NoBody
		if body != nil {
			reqBody = bytes.NewReader(body)
		}
		req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, reqBody)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Accept", "application/json")
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := c.http.Do(req)
		if err != nil {
			return nil, err
		}
		data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseSize))
		resp.Body.Close()
		if err != nil {
			return nil, err
		}
		if resp.StatusCode == http.StatusUnauthorized && attempt == 0 {
			c.invalidate(token)
			continue
		}
		if resp.StatusCode < 200 || resp.StatusCode > 299 {
			se := &statusError{Method: method, Path: path, Status: resp.StatusCode}
			var apiErr struct {
				Code string `json:"error"`
			}
			if json.Unmarshal(data, &apiErr) == nil {
				se.Code = apiErr.Code
			}
			return nil, se
		}
		return data, nil
	}
}

// accessToken returns the cached token, or gets a new one. The lock is held
// during the request, so that concurrent callers do not all get a token.
func (c *apiClient) accessToken(ctx context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.token != "" && (c.expiry.IsZero() || time.Now().Before(c.expiry)) {
		return c.token, nil
	}
	resp, err := c.auth.Token(ctx, &auth.TokenRequest{Scopes: c.scopes})
	if err != nil {
		return "", fmt.Errorf("agent: get access token: %w", err)
	}
	c.token = resp.AccessToken
	c.expiry = time.Time{}
	if resp.ExpiresIn > 0 {
		c.expiry = time.Now().Add(time.Duration(resp.ExpiresIn)*time.Second - tokenRefreshMargin)
	}
	return c.token, nil
}

func (c *apiClient) invalidate(token string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.token == token {
		c.token = ""
	}
}
