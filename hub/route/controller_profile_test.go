//go:build !with_controller_profiler

package route

import (
	"testing"

	"github.com/metacubex/http"
	"github.com/metacubex/http/httptest"
)

func TestNormalBuildDoesNotServePerformanceProfiles(t *testing.T) {
	for _, debug := range []bool{false, true} {
		mux := router(debug, "fixture", "", Cors{})
		for _, path := range []string{"/debug/pprof/", "/debug/pprof/no-such-profile"} {
			req := httptest.NewRequest(http.MethodGet, path, nil)
			req.Header.Set("Authorization", "Bearer fixture")
			res := httptest.NewRecorder()
			mux.ServeHTTP(res, req)
			if res.Code != http.StatusNotFound {
				t.Errorf("unexpected profiling handler for %s (debug=%v)", path, debug)
			}
		}
	}
}
