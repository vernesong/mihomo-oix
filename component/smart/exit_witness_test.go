package smart

import (
	"fmt"
	"testing"
	"time"
)

// An expired mute must release its witness slot when the witness map is full,
// otherwise new unanswerable targets cannot be recorded until target pruning runs.
func TestPruneWitnessesDropsExpiredMutes(t *testing.T) {
	var state ExitState
	base := time.Unix(1_700_000_000, 0)

	for i := range traceWitnessNodes {
		state.NoteTargetUnanswerable("expired.example", fmt.Sprintf("node-%d", i), base)
	}
	if state.targetDue("expired.example", "node-check", exitRegionTTL, exitProbeRetryGap, base.Add(time.Minute)) {
		t.Fatal("expired.example was not muted before expiry")
	}

	after := base.Add(noTraceTTL)
	for i := range traceWitnessNodes {
		state.NoteTargetUnanswerable("active.example", fmt.Sprintf("node-%d", i), after)
	}
	for i := range targetLabelMaxEntries - 2 {
		state.NoteTargetUnanswerable(fmt.Sprintf("fresh-%d.example", i), "node-0", after)
	}
	if len(state.witnesses) != targetLabelMaxEntries {
		t.Fatalf("witnesses has %d entries, want %d", len(state.witnesses), targetLabelMaxEntries)
	}

	for i := range traceWitnessNodes {
		state.NoteTargetUnanswerable("new.example", fmt.Sprintf("node-%d", i), after)
	}

	if state.targetDue("new.example", "node-check", exitRegionTTL, exitProbeRetryGap, after) {
		t.Fatal("new.example was not muted after pruning an expired mute")
	}
	if _, ok := state.noTrace["expired.example"]; ok {
		t.Fatal("expired mute stayed in noTrace")
	}
	if _, ok := state.witnesses["expired.example"]; ok {
		t.Fatal("expired mute kept its witnesses")
	}
	if state.targetDue("active.example", "node-check", exitRegionTTL, exitProbeRetryGap, after) {
		t.Fatal("active.example lost its mute during witness pruning")
	}
	if _, ok := state.witnesses["active.example"]; !ok {
		t.Fatal("active.example lost its witnesses during witness pruning")
	}
}
