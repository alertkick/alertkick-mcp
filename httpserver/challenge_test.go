package httpserver

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestOpenAIAppsChallengeServesBareTokenOr404(t *testing.T) {
	s := testServer()
	rec := httptest.NewRecorder()
	s.openAIAppsChallenge(rec, httptest.NewRequest(http.MethodGet, "/.well-known/openai-apps-challenge", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("unset token: status %d, want 404", rec.Code)
	}

	s.cfg.OpenAIAppsChallenge = "tok-123"
	rec = httptest.NewRecorder()
	s.openAIAppsChallenge(rec, httptest.NewRequest(http.MethodGet, "/.well-known/openai-apps-challenge", nil))
	body, _ := io.ReadAll(rec.Body)
	if rec.Code != http.StatusOK || string(body) != "tok-123" {
		t.Fatalf("got %d %q, want 200 \"tok-123\"", rec.Code, body)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "text/plain; charset=utf-8" {
		t.Fatalf("Content-Type %q", ct)
	}
}
