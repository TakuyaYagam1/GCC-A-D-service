package v1

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/TakuyaYagam1/skills/internal/adapter/primary/http/middleware"
)

func newTestServer(t *testing.T) http.Handler {
	t.Helper()
	handler, err := NewServer(NewHandler(nil, nil, FeatureSet{}, false), middleware.NewSecurityHandler(nil))
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	return handler
}

func TestRouterHealthIncludesRequestID(t *testing.T) {
	handler := newTestServer(t)
	request := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	request.Header.Set("X-Request-ID", "request-42")
	response := httptest.NewRecorder()

	handler.ServeHTTP(response, request)

	if response.Code != http.StatusOK {
		t.Fatalf("health status = %d, want %d", response.Code, http.StatusOK)
	}
	if got := response.Header().Get("X-Request-ID"); got != "request-42" {
		t.Fatalf("X-Request-ID = %q, want request-42", got)
	}
	var health struct {
		Status string `json:"status"`
	}
	if err := json.NewDecoder(response.Body).Decode(&health); err != nil {
		t.Fatalf("decode health response: %v", err)
	}
	if health.Status != "ok" {
		t.Fatalf("health status body = %q, want ok", health.Status)
	}
}

func TestRouterErrorsUseCentralEnvelopeAndRequestID(t *testing.T) {
	handler := newTestServer(t)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/auth/register", strings.NewReader("{"))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-Request-ID", "bad request id")
	response := httptest.NewRecorder()

	handler.ServeHTTP(response, request)

	if response.Code != http.StatusBadRequest {
		t.Fatalf("registration status = %d, want %d", response.Code, http.StatusBadRequest)
	}
	requestID := response.Header().Get("X-Request-ID")
	if requestID == "" || requestID == "bad request id" || strings.ContainsAny(requestID, " \t\r\n") {
		t.Fatalf("invalid request ID was not replaced with a safe value: %q", requestID)
	}
	var envelope struct {
		Code      string `json:"code"`
		Message   string `json:"message"`
		RequestID string `json:"request_id"`
	}
	if err := json.NewDecoder(response.Body).Decode(&envelope); err != nil {
		t.Fatalf("decode error response: %v", err)
	}
	if envelope.Code != "bad_request" || envelope.Message == "" {
		t.Fatalf("error envelope = %#v, want bad_request code and message", envelope)
	}
	if envelope.RequestID != requestID {
		t.Fatalf("error request_id = %q, X-Request-ID = %q", envelope.RequestID, requestID)
	}
}

func TestRouterBoundsJSONBodies(t *testing.T) {
	body := `{"username":"holder","password":"correct horse battery staple"}`
	body += strings.Repeat(" ", 131073-len(body))
	handler := newTestServer(t)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/auth/register", strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()

	handler.ServeHTTP(response, request)

	if response.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized JSON status = %d, want %d", response.Code, http.StatusRequestEntityTooLarge)
	}
}

func TestRouterNotFoundUsesCentralEnvelope(t *testing.T) {
	handler := newTestServer(t)
	request := httptest.NewRequest(http.MethodGet, "/does-not-exist", nil)
	response := httptest.NewRecorder()

	handler.ServeHTTP(response, request)

	if response.Code != http.StatusNotFound {
		t.Fatalf("unknown route status = %d, want %d", response.Code, http.StatusNotFound)
	}
	var envelope struct {
		Code      string `json:"code"`
		RequestID string `json:"request_id"`
	}
	if err := json.NewDecoder(response.Body).Decode(&envelope); err != nil {
		t.Fatalf("decode not-found response: %v", err)
	}
	if envelope.Code != "not_found" || envelope.RequestID == "" {
		t.Fatalf("not-found envelope = %#v, want request ID and not_found code", envelope)
	}
	if got := response.Header().Get("X-Request-ID"); got != envelope.RequestID {
		t.Fatalf("error request_id = %q, X-Request-ID = %q", envelope.RequestID, got)
	}
}

func TestRouterRequiresAuthenticationForProtectedRoute(t *testing.T) {
	handler := newTestServer(t)
	request := httptest.NewRequest(http.MethodGet, "/api/v1/me", nil)
	request.Header.Set("X-Request-ID", "protected-request-42")
	response := httptest.NewRecorder()

	handler.ServeHTTP(response, request)

	if response.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status = %d, want %d", response.Code, http.StatusUnauthorized)
	}
	var envelope struct {
		Code      string `json:"code"`
		Message   string `json:"message"`
		RequestID string `json:"request_id"`
	}
	if err := json.NewDecoder(response.Body).Decode(&envelope); err != nil {
		t.Fatalf("decode unauthorized response: %v", err)
	}
	if envelope.Code != "unauthorized" || envelope.Message == "" {
		t.Fatalf("unauthorized envelope = %#v, want unauthorized code and message", envelope)
	}
	if envelope.RequestID != "protected-request-42" || response.Header().Get("X-Request-ID") != envelope.RequestID {
		t.Fatalf("unauthorized request ID = %q, header = %q", envelope.RequestID, response.Header().Get("X-Request-ID"))
	}
}
