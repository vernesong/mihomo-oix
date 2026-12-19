//go:build with_controller_profiler

package route

import (
	"testing"

	"github.com/metacubex/http"
	"github.com/metacubex/http/httptest"
)

func TestDevelopmentProfilerIsOptIn(t *testing.T) {
	for _, tc := range []struct {
		debug bool
		want  int
	}{{false, http.StatusNotFound}, {true, http.StatusOK}} {
		req := httptest.NewRequest(http.MethodGet, "/debug/pprof/", nil)
		req.Header.Set("Authorization", "Bearer fixture")
		res := httptest.NewRecorder()
		router(tc.debug, "fixture", "", Cors{}).ServeHTTP(res, req)
		if res.Code != tc.want {
			t.Errorf("debug=%v: got %d want %d", tc.debug, res.Code, tc.want)
		}
	}
}
