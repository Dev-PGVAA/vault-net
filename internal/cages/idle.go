package cages

import (
	"sync"
	"time"

	"vaultnet/internal/types"
)

const IdleGraceDuration = 60 * time.Second

type idleEntry struct {
	lastActivity time.Time
	graceStarted time.Time
	snoozedUntil time.Time
}

// IdleMonitor tracks per-cage activity and triggers Smart Idle Auto-Stop after a 60-second grace banner.
type IdleMonitor struct {
	mu      sync.Mutex
	entries map[string]*idleEntry
}

// NewIdleMonitor creates an empty IdleMonitor.
func NewIdleMonitor() *IdleMonitor {
	return &IdleMonitor{entries: make(map[string]*idleEntry)}
}

// Touch marks cageID as actively used right now, cancelling any pending grace countdown.
func (m *IdleMonitor) Touch(cageID string, now time.Time) {
	if m == nil || cageID == "" {
		return
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	e := m.ensureLocked(cageID, now)
	e.lastActivity = now
	e.graceStarted = time.Time{}
}

// Snooze postpones auto-stop for cageID by duration d and cancels any active grace countdown.
func (m *IdleMonitor) Snooze(cageID string, d time.Duration, now time.Time) time.Time {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if d <= 0 {
		d = 30 * time.Minute
	}
	until := now.Add(d)
	if m == nil {
		return until
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	e := m.ensureLocked(cageID, now)
	e.lastActivity = now
	e.graceStarted = time.Time{}
	e.snoozedUntil = until
	return until
}

// Clear removes tracking state when a cage is stopped or deleted.
func (m *IdleMonitor) Clear(cageID string) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.entries, cageID)
}

func (m *IdleMonitor) ensureLocked(cageID string, now time.Time) *idleEntry {
	e, ok := m.entries[cageID]
	if !ok {
		e = &idleEntry{lastActivity: now}
		m.entries[cageID] = e
	}
	return e
}

// Evaluate computes current idle statuses for all cages and returns cage IDs whose 60s grace period has elapsed.
func (m *IdleMonitor) Evaluate(cages []types.AGYCageConfig, running map[string]bool, now time.Time) (map[string]types.CageIdleStatus, []string) {
	if m == nil {
		return map[string]types.CageIdleStatus{}, nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	statuses := make(map[string]types.CageIdleStatus, len(cages))
	var toStop []string

	for _, c := range cages {
		isRunning := running[c.ID]
		timeoutSecs := int64(c.IdleStopMinutes) * 60
		enabled := c.IdleStopMinutes > 0 && c.RuntimeMode == types.CageModeContainer

		if !isRunning {
			delete(m.entries, c.ID)
			statuses[c.ID] = types.CageIdleStatus{
				CageID:      c.ID,
				Enabled:     enabled,
				State:       "stopped",
				TimeoutSecs: timeoutSecs,
			}
			continue
		}

		e := m.ensureLocked(c.ID, now)
		idleSecs := int64(now.Sub(e.lastActivity).Seconds())
		if idleSecs < 0 {
			idleSecs = 0
		}

		st := types.CageIdleStatus{
			CageID:         c.ID,
			Enabled:        enabled,
			State:          "active",
			IdleSecs:       idleSecs,
			TimeoutSecs:    timeoutSecs,
			LastActivityAt: e.lastActivity,
		}
		if !e.snoozedUntil.IsZero() && now.Before(e.snoozedUntil) {
			su := e.snoozedUntil
			st.SnoozedUntil = &su
			e.graceStarted = time.Time{}
			statuses[c.ID] = st
			continue
		}
		if !enabled {
			e.graceStarted = time.Time{}
			statuses[c.ID] = st
			continue
		}

		if idleSecs >= timeoutSecs {
			if e.graceStarted.IsZero() {
				e.graceStarted = now
			}
			graceElapsed := now.Sub(e.graceStarted)
			if graceElapsed >= IdleGraceDuration {
				st.State = "grace"
				st.GraceSecsLeft = 0
				toStop = append(toStop, c.ID)
			} else {
				st.State = "grace"
				left := int64((IdleGraceDuration - graceElapsed).Seconds())
				if left < 1 {
					left = 1
				}
				st.GraceSecsLeft = left
			}
		} else if idleSecs >= timeoutSecs/2 {
			e.graceStarted = time.Time{}
			st.State = "idle"
		} else {
			e.graceStarted = time.Time{}
			st.State = "active"
		}
		statuses[c.ID] = st
	}
	return statuses, toStop
}
