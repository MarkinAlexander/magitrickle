package tests

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"magitrickle"
	"magitrickle/api/v1"

	"github.com/go-chi/chi/v5"
)

type putGroupsTestApp struct {
	*magitrickle.App
	saved bool
}

func (a *putGroupsTestApp) SaveConfig() error {
	a.saved = true
	return nil
}

func TestPutGroupsNoOpReturnsAndSaves(t *testing.T) {
	// Use the real group/subscription code (including its locks) without
	// starting netfilter or touching a config file.
	core := &putGroupsTestApp{App: &magitrickle.App{}}
	router := chi.NewRouter()
	router.Mount("/api/v1", v1.NewRouter(core))
	req := httptest.NewRequest(http.MethodPut, "/api/v1/groups?save=true", strings.NewReader(`{"groups":[]}`))
	req.Header.Set("Content-Type", "application/json")
	resp := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		router.ServeHTTP(resp, req)
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("PUT /api/v1/groups hung before returning")
	}
	if resp.Code != http.StatusOK {
		t.Fatalf("PUT /api/v1/groups returned %d: %s", resp.Code, resp.Body)
	}
	if !core.saved {
		t.Fatal("PUT /api/v1/groups did not reach SaveConfig")
	}
}
