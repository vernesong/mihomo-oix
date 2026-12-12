package tproxy

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// useTestJournal points the journal at a temporary file and lets the test decide which
// processes are running.
func useTestJournal(t *testing.T, running map[int]string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "tproxy-firewall.json")
	oldPath, oldCommand, oldRun := firewallJournalPath, processCommand, runIPTablesCommand
	firewallJournalPath = func() string { return path }
	processCommand = func(pid int) (string, bool) {
		command, ok := running[pid]
		return command, ok
	}
	t.Cleanup(func() {
		firewallJournalPath, processCommand, runIPTablesCommand = oldPath, oldCommand, oldRun
		iptablesCleanup = nil
		firewallState.cleanup, firewallState.journal = nil, nil
	})
	return path
}

func writeJournal(t *testing.T, path string, j firewallJournal) {
	t.Helper()
	data, err := json.Marshal(j)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func recordCommands(t *testing.T, fail func(string) error) *[]string {
	var ran []string
	runIPTablesCommand = func(command string) (string, error) {
		ran = append(ran, command)
		if fail != nil {
			return "", fail(command)
		}
		return "", nil
	}
	return &ran
}

var leftover = []string{
	"ip -f inet route del local default dev lo table 0x2d0",
	"ip -f inet rule del fwmark 0x2d0 lookup 0x2d0",
	"iptables -t mangle -X mihomo_divert",
}

// A process that ended without cleaning up left its rules: the next start removes them,
// newest first, and forgets the record.
func TestRecoverRemovesRulesOfAnEndedProcess(t *testing.T) {
	path := useTestJournal(t, map[int]string{})
	writeJournal(t, path, firewallJournal{PID: 4242, Command: "mihomo", Backend: "iptables", IPTables: leftover})
	ran := recordCommands(t, nil)

	recoverStaleFirewall()

	want := slices.Clone(leftover)
	slices.Reverse(want)
	if !slices.Equal(*ran, want) {
		t.Fatalf("ran %q, want %q", *ran, want)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("the record of the removed rules was kept")
	}
}

// The rules of a running owner are left alone; a reused pid is not the owner.
func TestRecoverLeavesRulesOfARunningOwner(t *testing.T) {
	path := useTestJournal(t, map[int]string{4242: "mihomo", 4343: "sshd"})
	writeJournal(t, path, firewallJournal{PID: 4242, Command: "mihomo", Backend: "iptables", IPTables: leftover})
	ran := recordCommands(t, nil)
	recoverStaleFirewall()
	if len(*ran) != 0 {
		t.Fatalf("touched a running instance's rules: %q", *ran)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal("the running owner's record was removed")
	}

	writeJournal(t, path, firewallJournal{PID: 4343, Command: "mihomo", Backend: "iptables", IPTables: leftover})
	recoverStaleFirewall()
	if len(*ran) != len(leftover) {
		t.Fatalf("rules recorded under a reused pid were not removed: %q", *ran)
	}
}

// A rule that a firewall restart already flushed counts as removed; any other failure keeps
// the record for the next start.
func TestRecoverKeepsRecordWhenRemovalFails(t *testing.T) {
	path := useTestJournal(t, map[int]string{})
	writeJournal(t, path, firewallJournal{PID: 4242, Backend: "iptables", IPTables: leftover})
	recordCommands(t, func(command string) error {
		if command == leftover[2] {
			return errors.New("iptables: Bad rule (does a matching rule exist in that chain?).")
		}
		return errors.New("resource busy")
	})
	recoverStaleFirewall()
	if _, err := os.Stat(path); err != nil {
		t.Fatal("the record was dropped although rules may still be installed")
	}
}

// After an external flush every deletion reports a missing rule: cleanup completes instead of
// failing on every reload.
func TestCleanupAfterExternalFlush(t *testing.T) {
	path := useTestJournal(t, map[int]string{})
	iptablesCleanup = slices.Clone(leftover)
	firewallState.cleanup, firewallState.journal = CleanupTProxyIPTables, iptablesJournal
	saveFirewallJournal(iptablesJournal())
	recordCommands(t, func(command string) error {
		switch command {
		case leftover[0]:
			return errors.New("RTNETLINK answers: No such process")
		case leftover[1]:
			return errors.New("RTNETLINK answers: No such file or directory")
		default:
			return errors.New("iptables: No chain/target/match by that name.")
		}
	})
	if err := CleanupTProxyFirewall(); err != nil {
		t.Fatal(err)
	}
	if len(iptablesCleanup) != 0 || firewallState.cleanup != nil {
		t.Fatal("cleanup kept rules that no longer exist")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("the record outlived a complete cleanup")
	}
}

func TestCleanupFailureUpdatesRecord(t *testing.T) {
	path := useTestJournal(t, map[int]string{})
	iptablesCleanup = slices.Clone(leftover)
	firewallState.cleanup, firewallState.journal = CleanupTProxyIPTables, iptablesJournal
	recordCommands(t, func(command string) error {
		if command == leftover[1] {
			return errors.New("resource busy")
		}
		return nil
	})
	if err := CleanupTProxyFirewall(); err == nil {
		t.Fatal("a failed deletion was reported as success")
	}
	data, err := os.ReadFile(path)
	var j firewallJournal
	if err != nil || json.Unmarshal(data, &j) != nil || !slices.Equal(j.IPTables, leftover[:2]) || j.PID != os.Getpid() {
		t.Fatalf("record %s, %v; want the two rules still installed under this process", data, err)
	}
}

func TestNFTCleanupAfterExternalFlush(t *testing.T) {
	f := testNFTFirewall(t)
	if err := f.setup(); err != nil {
		t.Fatal(err)
	}
	f.run = func(input, name string, args ...string) ([]byte, error) {
		if name == "ip" {
			return nil, errors.New("RTNETLINK answers: No such file or directory")
		}
		return nil, nil
	}
	if err := f.cleanup(); err != nil || f.tableApplied || f.ruleAdded || f.routeAdded {
		t.Fatalf("cleanup = %v, state %+v", err, f.journal())
	}
}
