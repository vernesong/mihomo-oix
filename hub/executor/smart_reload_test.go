package executor

import (
	"bytes"
	"path/filepath"
	"runtime/pprof"
	"strings"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/profile/cachefile"
	C "github.com/metacubex/mihomo/constant"
)

func smartTimedTasks() int {
	time.Sleep(100 * time.Millisecond) // cancelled tasks leave asynchronously
	var buf bytes.Buffer
	_ = pprof.Lookup("goroutine").WriteTo(&buf, 2)
	return strings.Count(buf.String(), "created by github.com/metacubex/mihomo/adapter/outboundgroup.runTimedTask")
}

// A configuration rejected after its groups were built (a rule naming a missing proxy is
// the most common mistake in a reload) must not leave their background tasks behind: the
// groups never reach the tunnel, so nothing else would ever close them.
func TestRejectedConfigStopsSmartGroupTasks(t *testing.T) {
	home := t.TempDir()
	previousHome, previousConfig := C.Path.HomeDir(), C.Path.Config()
	C.SetHomeDir(home)
	C.SetConfig(filepath.Join(home, "config.yaml"))
	t.Cleanup(func() {
		C.SetHomeDir(previousHome)
		C.SetConfig(previousConfig)
	})
	// The Smart groups open the process-wide cache file under this home; Windows cannot
	// remove the directory while it is open. Compare the name used to open it:
	// Path.Cache joins with a forward slash even on Windows.
	t.Cleanup(func() {
		if cache := cachefile.Cache(); cache.DB != nil && cache.DB.Path() == C.Path.Cache() {
			if err := cache.Close(); err != nil {
				t.Errorf("close the test cache: %v", err)
			}
		}
	})

	rejected := map[string]string{
		"missing rule target": `
proxies:
  - {name: a, type: socks5, server: 127.0.0.1, port: 1080}
proxy-groups:
  - {name: smart-a, type: smart, proxies: [a]}
  - {name: smart-b, type: smart, proxies: [a]}
rules:
  - DOMAIN,example.com,missing
`,
		"invalid later group": `
proxies:
  - {name: a, type: socks5, server: 127.0.0.1, port: 1080}
proxy-groups:
  - {name: smart-a, type: smart, proxies: [a]}
  - {name: broken, type: select, proxies: [missing]}
`,
	}

	before := smartTimedTasks()
	for name, config := range rejected {
		for range 2 {
			if _, err := ParseWithBytes([]byte(config)); err == nil {
				t.Fatalf("%s: the configuration was accepted", name)
			}
		}
		if leaked := smartTimedTasks() - before; leaked != 0 {
			t.Fatalf("%s: rejected configurations left %d Smart tasks running", name, leaked)
		}
	}
}
