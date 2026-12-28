// SPDX-License-Identifier: BSD-3-Clause

//go:build !js && (!with_controller_profiler || wasm)

package tsweb

const profilingEnabled = false

func addProfilingHandlers(*DebugHandler) {}
