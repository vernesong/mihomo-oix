//go:build with_controller_profiler

package route

import (
	"github.com/metacubex/chi"
	"github.com/metacubex/chi/middleware"
)

func mountControllerProfiler(r chi.Router) {
	r.Mount("/", middleware.Profiler())
}
