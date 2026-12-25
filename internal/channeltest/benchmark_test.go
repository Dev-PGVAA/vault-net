package channeltest

import (
	"errors"
	"testing"

	"vaultnet/internal/types"
)

func TestComputeStatsAndFailureClassification(t *testing.T) {
	samples := []types.ChannelSample{
		{Seq: 1, RTTMs: 30, OK: true},
		{Seq: 2, RTTMs: 40, OK: true},
		{Seq: 3, RTTMs: 36, OK: true},
		{Seq: 4, RTTMs: 0, OK: false, Error: "TIMEOUT"},
		{Seq: 5, RTTMs: 44, OK: true},
	}
	med, p95, jit, loss := ComputeStats(samples)
	if med != 40 || p95 != 44 {
		t.Fatalf("expected median=40 p95=44, got med=%d p95=%d", med, p95)
	}
	if loss != 20.0 {
		t.Fatalf("expected 20%% loss, got %.1f%%", loss)
	}
	if jit != 7.0 {
		t.Fatalf("expected jitter 7.0ms ((|40-30|+|36-40|)/2), got %.1f", jit)
	}

	minMs, med2, p952, maxMs, avgMs, jit2, loss2 := ComputeFullStats(samples)
	if minMs != 30 || maxMs != 44 || med2 != 40 || p952 != 44 || avgMs != 37.5 || jit2 != 7.0 || loss2 != 20.0 {
		t.Fatalf("unexpected full stats: min=%d avg=%.1f med=%d p95=%d max=%d jit=%.1f loss=%.1f",
			minMs, avgMs, med2, p952, maxMs, jit2, loss2)
	}

	if code := ClassifyFailureCode(errors.New("unexpected EOF")); code != "TLS_EOF_PQ_CLIENTHELLO" {
		t.Fatalf("unexpected failure code: %s", code)
	}
	if code := ClassifyFailureCode(errors.New("context deadline exceeded")); code != "TIMEOUT" {
		t.Fatalf("unexpected timeout code: %s", code)
	}
}
