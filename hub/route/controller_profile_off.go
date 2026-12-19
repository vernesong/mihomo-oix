//go:build !with_controller_profiler

package route

import "github.com/metacubex/chi"

func mountControllerProfiler(chi.Router) {}
