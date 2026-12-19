package tproxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"
)

// firewallJournal records the rules this process installed. A process that ends without
// cleaning up (a crash, SIGKILL, an OOM kill) leaves its route behind, and every later
// start would take that route for another instance and refuse to set up; with the journal
// the next start removes them. The rules of an owner that is still running stay untouched.
type firewallJournal struct {
	PID      int      `json:"pid"`
	Command  string   `json:"command"` // the owner's process name: a reused pid is not the owner
	Backend  string   `json:"backend"`
	IPTables []string `json:"iptables,omitempty"` // undo commands in install order
	NFTTable bool     `json:"nftTable,omitempty"`
	NFTRule  bool     `json:"nftRule,omitempty"`
	NFTRoute bool     `json:"nftRoute,omitempty"`
}

var (
	firewallJournalPath = func() string {
		return filepath.Join(C.Path.HomeDir(), "tproxy-firewall.json")
	}
	processCommand = func(pid int) (string, bool) {
		comm, err := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid))
		if err != nil {
			return "", false
		}
		return strings.TrimSpace(string(comm)), true
	}
)

func (j *firewallJournal) ownerRunning() bool {
	if j.PID == os.Getpid() {
		return false // this process lost track of its own rules
	}
	command, alive := processCommand(j.PID)
	return alive && (j.Command == "" || command == j.Command)
}

func saveFirewallJournal(j firewallJournal) {
	j.PID = os.Getpid()
	j.Command, _ = processCommand(j.PID)
	data, err := json.Marshal(j)
	if err == nil {
		err = utils.WriteFileAtomic(context.Background(), firewallJournalPath(), data, 0o600)
	}
	if err != nil {
		log.Warnln("[TPROXY] Failed to record the installed firewall rules: %s", err)
	}
}

func removeFirewallJournal() {
	if err := os.Remove(firewallJournalPath()); err != nil && !os.IsNotExist(err) {
		log.Warnln("[TPROXY] Failed to remove the firewall rule record: %s", err)
	}
}

// recoverStaleFirewall removes the rules a previous process recorded and could not clean
// up itself.
func recoverStaleFirewall() {
	data, err := os.ReadFile(firewallJournalPath())
	if err != nil {
		if !os.IsNotExist(err) {
			log.Warnln("[TPROXY] Failed to read the firewall rule record: %s", err)
		}
		return
	}
	var j firewallJournal
	if err := json.Unmarshal(data, &j); err != nil {
		log.Warnln("[TPROXY] Ignoring an unreadable firewall rule record: %s", err)
		removeFirewallJournal()
		return
	}
	if j.ownerRunning() {
		log.Warnln("[TPROXY] Firewall rules belong to running process %d, leaving them alone", j.PID)
		return
	}

	switch j.Backend {
	case "iptables":
		_, err = undoIPTablesCommands(slices.Clone(j.IPTables))
	case "nftables":
		fw := &nftFirewall{run: runFirewallCommand, tableApplied: j.NFTTable, ruleAdded: j.NFTRule, routeAdded: j.NFTRoute}
		err = fw.cleanup()
	default:
		err = fmt.Errorf("unknown backend %q", j.Backend)
	}
	if err != nil {
		// kept: the next start tries again
		log.Warnln("[TPROXY] Failed to remove the firewall rules left by process %d: %s", j.PID, err)
		return
	}
	removeFirewallJournal()
	log.Warnln("[TPROXY] Removed the firewall rules left by process %d, which did not clean up", j.PID)
}

// alreadyRemoved reports the answer of ip, iptables and nft to deleting something that is
// not there, e.g. after a firewall restart flushed it: the deletion is done.
func alreadyRemoved(err error) bool {
	if err == nil {
		return false
	}
	text := strings.ToLower(err.Error())
	for _, gone := range []string{
		"no such file or directory",          // ip rule del, nft
		"no such process",                    // ip route del
		"does a matching rule exist",         // iptables -D
		"no chain/target/match by that name", // iptables -X, -D on a missing chain
		"bad rule",                           // iptables-nft -D
	} {
		if strings.Contains(text, gone) {
			return true
		}
	}
	return errors.Is(err, os.ErrNotExist)
}
