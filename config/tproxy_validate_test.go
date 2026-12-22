package config

import "testing"

// A firewall setup that cannot be applied is a parse error: found while applying a
// reload, it used to end the process with half of the new configuration in place.
func TestValidateTProxyFirewall(t *testing.T) {
	valid := func() *Config {
		cfg := &Config{
			General:  &General{},
			IPTables: &IPTables{Enable: true, DnsRedirect: true},
			DNS:      &DNS{Enable: true, Listen: "127.0.0.1:1053"},
		}
		cfg.General.TProxyPort = 7893
		return cfg
	}
	if err := validateTProxyFirewall(valid(), "linux"); err != nil {
		t.Fatalf("a valid setup was rejected: %v", err)
	}

	for name, broken := range map[string]func(*Config){
		"tun":            func(c *Config) { c.General.Tun.Enable = true },
		"no tproxy port": func(c *Config) { c.General.TProxyPort = 0 },
		"port too high":  func(c *Config) { c.General.TProxyPort = 70000 },
		"dns disabled":   func(c *Config) { c.DNS.Enable = false },
		"dns name":       func(c *Config) { c.DNS.Listen = "localhost:1053" },
		"dns port zero":  func(c *Config) { c.DNS.Listen = "127.0.0.1:0" },
	} {
		cfg := valid()
		broken(cfg)
		if err := validateTProxyFirewall(cfg, "linux"); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if err := validateTProxyFirewall(cfg, "darwin"); err != nil {
			t.Errorf("%s: rejected where no firewall is set up: %v", name, err)
		}
	}

	off := valid()
	off.IPTables.Enable = false
	off.General.Tun.Enable = true
	if err := validateTProxyFirewall(off, "linux"); err != nil {
		t.Fatalf("checked although the firewall is off: %v", err)
	}
}
