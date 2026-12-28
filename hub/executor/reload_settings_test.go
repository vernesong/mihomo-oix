package executor

import (
	"path/filepath"
	"runtime"
	"testing"

	"github.com/metacubex/mihomo/component/dialer"
	"github.com/metacubex/mihomo/component/resolver"
	"github.com/metacubex/mihomo/component/smart/lightgbm"
	"github.com/metacubex/mihomo/config"
	C "github.com/metacubex/mihomo/constant"
)

func useTempHome(t *testing.T) {
	t.Helper()
	home := t.TempDir()
	previousHome, previousConfig := C.Path.HomeDir(), C.Path.Config()
	C.SetHomeDir(home)
	C.SetConfig(filepath.Join(home, "config.yaml"))
	t.Cleanup(func() {
		C.SetHomeDir(previousHome)
		C.SetConfig(previousConfig)
	})
}

// Parsing a reload must leave the running outbound network settings alone: with the
// automatic TPROXY firewall the routing mark is what the firewall rules exempt, and a
// candidate that sets none (0) would take the exemption from every connection the core
// opens while the reload parses.
func TestParseKeepsRunningRoutingMark(t *testing.T) {
	useTempHome(t)
	previousApplied := generalApplied.Load()
	previousMark := dialer.DefaultRoutingMark.Load()
	previousInterface := dialer.DefaultInterface.Load()
	previousDisableIPv6 := resolver.DisableIPv6
	previousCollector := lightgbm.CollectorSizeMB()
	t.Cleanup(func() {
		generalApplied.Store(previousApplied)
		dialer.DefaultRoutingMark.Store(previousMark)
		dialer.DefaultInterface.Store(previousInterface)
		resolver.DisableIPv6 = previousDisableIPv6
		lightgbm.InitCollector(previousCollector)
	})
	generalApplied.Store(false)

	running := GetGeneral()
	running.RoutingMark = firewallRoutingMark
	running.Interface = "eth0"
	running.IPv6 = true
	updateGeneral(running, false)

	candidate := GetGeneral()
	candidate.RoutingMark = 0
	candidate.Interface = "wlan0"
	candidate.IPv6 = false
	restore := temporaryUpdateGeneral(candidate)
	if got := dialer.DefaultRoutingMark.Load(); got != firewallRoutingMark {
		restore()
		t.Fatalf("routing mark during the parse = %d, want the running %d", got, firewallRoutingMark)
	}
	if got := dialer.DefaultInterface.Load(); got != "eth0" {
		restore()
		t.Fatalf("interface during the parse = %q, want the running %q", got, "eth0")
	}
	if resolver.DisableIPv6 {
		restore()
		t.Fatal("IPv6 was disabled during the parse, want the running setting kept")
	}
	restore()
	if got := dialer.DefaultRoutingMark.Load(); got != firewallRoutingMark {
		t.Fatalf("routing mark after the parse = %d, want %d", got, firewallRoutingMark)
	}
	if got := dialer.DefaultInterface.Load(); got != "eth0" {
		t.Fatalf("interface after the parse = %q, want %q", got, "eth0")
	}
	if resolver.DisableIPv6 {
		t.Fatal("IPv6 was disabled after the parse, want the running setting kept")
	}
}

// Before any configuration has been applied, downloads made while parsing the first
// configuration need the candidate's routing mark, interface and IPv6 setting; the
// rollback restores the previous values afterwards.
func TestFirstParseAppliesOutboundNetworkSettings(t *testing.T) {
	useTempHome(t)
	previousApplied := generalApplied.Load()
	previousMark := dialer.DefaultRoutingMark.Load()
	previousInterface := dialer.DefaultInterface.Load()
	previousDisableIPv6 := resolver.DisableIPv6
	t.Cleanup(func() {
		generalApplied.Store(previousApplied)
		dialer.DefaultRoutingMark.Store(previousMark)
		dialer.DefaultInterface.Store(previousInterface)
		resolver.DisableIPv6 = previousDisableIPv6
	})

	generalApplied.Store(false)
	dialer.DefaultRoutingMark.Store(17)
	dialer.DefaultInterface.Store("eth0")
	resolver.DisableIPv6 = true

	previousCollector := lightgbm.CollectorSizeMB()

	candidate := GetGeneral()
	candidate.RoutingMark = 666
	candidate.Interface = "wan0"
	candidate.IPv6 = true
	candidate.SmartCollectorSize = previousCollector + 10
	restore := temporaryUpdateGeneral(candidate)

	if got := dialer.DefaultRoutingMark.Load(); got != 666 {
		restore()
		t.Fatalf("routing mark during first parse = %d, want 666", got)
	}
	if got := dialer.DefaultInterface.Load(); got != "wan0" {
		restore()
		t.Fatalf("interface during first parse = %q, want %q", got, "wan0")
	}
	if resolver.DisableIPv6 {
		restore()
		t.Fatal("DisableIPv6 during first parse = true, want false")
	}
	if got := lightgbm.CollectorSizeMB(); got != previousCollector {
		restore()
		t.Fatalf("Smart collector limit during first parse = %v MB, want %v MB", got, previousCollector)
	}

	restore()

	if got := dialer.DefaultRoutingMark.Load(); got != 17 {
		t.Fatalf("routing mark after rollback = %d, want 17", got)
	}
	if got := dialer.DefaultInterface.Load(); got != "eth0" {
		t.Fatalf("interface after rollback = %q, want %q", got, "eth0")
	}
	if !resolver.DisableIPv6 {
		t.Fatal("DisableIPv6 after rollback = false, want true")
	}
	if generalApplied.Load() {
		t.Fatal("temporaryUpdateGeneral marked the configuration as applied")
	}
}

// A rejected reload restores what the parse changed; the Smart training-data limit in
// force must survive it instead of falling back to the default.
func TestRejectedReloadKeepsSmartCollectorLimit(t *testing.T) {
	useTempHome(t)
	previousApplied := generalApplied.Load()
	previous := lightgbm.CollectorSizeMB()
	t.Cleanup(func() {
		generalApplied.Store(previousApplied)
		lightgbm.InitCollector(previous)
	})
	generalApplied.Store(false)

	running := GetGeneral()
	running.SmartCollectorSize = 10
	updateGeneral(running, false)
	if got := GetGeneral().SmartCollectorSize; got != 10 {
		t.Fatalf("the running configuration reports smart-collector-size %v, want 10", got)
	}

	if _, err := config.Parse([]byte("rules:\n  - DOMAIN,example.com,missing\n")); err == nil {
		t.Fatal("a rule naming a missing proxy was accepted")
	}
	if got := lightgbm.CollectorSizeMB(); got != 10 {
		t.Fatalf("after a rejected reload the Smart collector limit is %v MB, want 10", got)
	}
}

func TestFirewallMarkIsChosenBeforeTheGeneralSettings(t *testing.T) {
	for _, tc := range []struct {
		name   string
		enable bool
		mark   int
		want   int
	}{
		{name: "firewall without a mark", enable: true, want: firewallRoutingMark},
		{name: "firewall with a mark", enable: true, mark: 7, want: 7},
		{name: "no firewall", want: 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &config.Config{General: &config.General{}, IPTables: &config.IPTables{Enable: tc.enable}}
			cfg.General.RoutingMark = tc.mark
			settleFirewallMark(cfg)
			want := tc.want
			if runtime.GOOS != "linux" {
				want = tc.mark
			}
			if cfg.General.RoutingMark != want {
				t.Fatalf("routing mark = %d, want %d", cfg.General.RoutingMark, want)
			}
		})
	}
}
