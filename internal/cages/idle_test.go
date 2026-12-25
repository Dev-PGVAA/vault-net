package cages

import (
	"testing"
	"time"

	"vaultnet/internal/types"
)

func TestIdleMonitorGraceAndSnooze(t *testing.T) {
	mon := NewIdleMonitor()
	t0 := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	cages := []types.AGYCageConfig{
		{ID: "c1", RuntimeMode: types.CageModeContainer, IdleStopMinutes: 10},
		{ID: "c2", RuntimeMode: types.CageModeContainer, IdleStopMinutes: 0},
	}
	running := map[string]bool{"c1": true, "c2": true}

	mon.Touch("c1", t0)
	statuses, toStop := mon.Evaluate(cages, running, t0.Add(2*time.Minute))
	if statuses["c1"].State != "active" || len(toStop) != 0 {
		t.Fatalf("expected active at 2m: %+v stop=%v", statuses["c1"], toStop)
	}

	statuses, toStop = mon.Evaluate(cages, running, t0.Add(6*time.Minute))
	if statuses["c1"].State != "idle" || len(toStop) != 0 {
		t.Fatalf("expected idle at 6m: %+v stop=%v", statuses["c1"], toStop)
	}

	// Hit 10m timeout -> enters 60s grace
	statuses, toStop = mon.Evaluate(cages, running, t0.Add(10*time.Minute))
	if statuses["c1"].State != "grace" || statuses["c1"].GraceSecsLeft != 60 || len(toStop) != 0 {
		t.Fatalf("expected 60s grace at 10m: %+v stop=%v", statuses["c1"], toStop)
	}

	// Snooze during grace -> returns to active
	mon.Snooze("c1", 30*time.Minute, t0.Add(10*time.Minute+20*time.Second))
	statuses, toStop = mon.Evaluate(cages, running, t0.Add(25*time.Minute))
	if statuses["c1"].State != "active" || statuses["c1"].SnoozedUntil == nil || len(toStop) != 0 {
		t.Fatalf("expected snoozed active at 25m: %+v stop=%v", statuses["c1"], toStop)
	}

	// After snooze expires + 10m idle + 61s grace -> scheduled to stop
	tAfter := t0.Add(41 * time.Minute)
	statuses, toStop = mon.Evaluate(cages, running, tAfter)
	if statuses["c1"].State != "grace" || len(toStop) != 0 {
		t.Fatalf("expected second grace window at 41m: %+v stop=%v", statuses["c1"], toStop)
	}
	statuses, toStop = mon.Evaluate(cages, running, tAfter.Add(61*time.Second))
	if len(toStop) != 1 || toStop[0] != "c1" {
		t.Fatalf("expected c1 in toStop after 61s grace, got %v (status=%+v)", toStop, statuses["c1"])
	}
}
