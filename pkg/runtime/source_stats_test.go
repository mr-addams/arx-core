// ========================== pkg/runtime — source_stats_test.go =======================
//   Unit tests for sourceStatsTracker (update, shouldWarn) and pollSourceStats.
//
//   Strategy: the tracker is driven via update() (the same way runStats in engine.go
//   feeds it), then shouldWarn() is checked; pollSourceStats is run against local
//   mock sources (mockSource from engine_test.go + local panic variants).
//   boundary-invariant: import ONLY from arx-core/... and stdlib.

package runtime

import (
	"context"
	"testing"

	"github.com/mr-addams/arx-core/pkg/plugin"
)

// ++++++++++++++++++++++++++ Local mock sources +++++++++++++++++++++++++++++++++++++++

// statsSource — like mockSource but returns controlled Stats(). Needed for the
// happy-path pollSourceStats test: mockSource.Stats() is always empty.
type statsSource struct {
	name string
	st   plugin.SourceStats
}

func (s *statsSource) Name() string                                            { return s.name }
func (s *statsSource) Manifest() plugin.Manifest                               { return plugin.Manifest{} }
func (s *statsSource) Close() error                                            { return nil }
func (s *statsSource) Stats() plugin.SourceStats                               { return s.st }
func (s *statsSource) Run(ctx context.Context, out chan<- *plugin.Event) error { return nil }

// panicStatsSource — Stats() panics. Verifies recovery in pollSourceStats.
type panicStatsSource struct{ name string }

func (s *panicStatsSource) Name() string                                            { return s.name }
func (s *panicStatsSource) Manifest() plugin.Manifest                               { return plugin.Manifest{} }
func (s *panicStatsSource) Close() error                                            { return nil }
func (s *panicStatsSource) Stats() plugin.SourceStats                               { panic("Stats: intentional panic") }
func (s *panicStatsSource) Run(ctx context.Context, out chan<- *plugin.Event) error { return nil }

// panicNameSource — Name() panics. Verifies recovery when the panic happens before Stats().
type panicNameSource struct{}

func (s *panicNameSource) Name() string                                            { panic("Name: intentional panic") }
func (s *panicNameSource) Manifest() plugin.Manifest                               { return plugin.Manifest{} }
func (s *panicNameSource) Close() error                                            { return nil }
func (s *panicNameSource) Stats() plugin.SourceStats                               { return plugin.SourceStats{} }
func (s *panicNameSource) Run(ctx context.Context, out chan<- *plugin.Event) error { return nil }

// ++++++++++++++++++++++++++ update ++++++++++++++++++++++++++++++++++++++++++++++++++++

// TestSourceStatsUpdate — fold cumulative total, restart detection, reset semantics.
// Each row: a sequence of update() calls and the expected returns (base + cur).
func TestSourceStatsUpdate(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		seq  []plugin.SourceStats
		want []plugin.SourceStats
	}{
		{
			name: "growth",
			seq: []plugin.SourceStats{
				{LinesRead: 10, ParseErrors: 1, Dropped: 0},
				{LinesRead: 20, ParseErrors: 3, Dropped: 1},
				{LinesRead: 35, ParseErrors: 4, Dropped: 4},
			},
			want: []plugin.SourceStats{
				{LinesRead: 10, ParseErrors: 1, Dropped: 0},
				{LinesRead: 20, ParseErrors: 3, Dropped: 1},
				{LinesRead: 35, ParseErrors: 4, Dropped: 4},
			},
		},
		{
			name: "all counters reset",
			seq: []plugin.SourceStats{
				{LinesRead: 10, ParseErrors: 5, Dropped: 2},
				{LinesRead: 3, ParseErrors: 1, Dropped: 0},
			},
			want: []plugin.SourceStats{
				{LinesRead: 10, ParseErrors: 5, Dropped: 2},
				{LinesRead: 13, ParseErrors: 6, Dropped: 2},
			},
		},
		{
			name: "only ParseErrors below last",
			seq: []plugin.SourceStats{
				{LinesRead: 10, ParseErrors: 5, Dropped: 2},
				{LinesRead: 20, ParseErrors: 1, Dropped: 5},
			},
			want: []plugin.SourceStats{
				{LinesRead: 10, ParseErrors: 5, Dropped: 2},
				{LinesRead: 30, ParseErrors: 6, Dropped: 7},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tr := &sourceStatsTracker{}
			for i, in := range tc.seq {
				if got := tr.update(in); got != tc.want[i] {
					t.Errorf("update(%v) = %v, want %v", in, got, tc.want[i])
				}
			}
		})
	}
}

// TestSourceStatsUpdateTotalsNeverDecrease — a sequence with two resets:
// the cumulative counters never decrease, even when the source resets its own
// counters to zero twice (a reset folds the old total into base).
func TestSourceStatsUpdateTotalsNeverDecrease(t *testing.T) {
	t.Parallel()

	tr := &sourceStatsTracker{}
	var prev plugin.SourceStats
	first := true

	seq := []plugin.SourceStats{
		{LinesRead: 100, ParseErrors: 50, Dropped: 10},
		{LinesRead: 10, ParseErrors: 5, Dropped: 1},  // reset 1
		{LinesRead: 20, ParseErrors: 10, Dropped: 2}, // growth after reset
		{LinesRead: 5, ParseErrors: 2, Dropped: 0},   // reset 2
		{LinesRead: 7, ParseErrors: 3, Dropped: 1},   // growth after second reset
	}

	for _, in := range seq {
		got := tr.update(in)
		if first {
			first = false
		} else if got.LinesRead < prev.LinesRead ||
			got.ParseErrors < prev.ParseErrors ||
			got.Dropped < prev.Dropped {
			t.Errorf("totals decreased: prev=%v cur=%v", prev, got)
		}
		prev = got
	}
}

// TestSourceStatsTotal — total() returns base+last per field WITHOUT mutating.
//
// Covers the fresh-tracker zero case, the post-update case, the post-reset case
// (base folds the old total), and the immutability contract: calling total()
// repeatedly must yield the same value.
func TestSourceStatsTotal(t *testing.T) {
	t.Parallel()

	tr := &sourceStatsTracker{}
	if got := tr.total(); got != (plugin.SourceStats{}) {
		t.Errorf("fresh total = %v, want zero", got)
	}

	tr.update(plugin.SourceStats{LinesRead: 10, ParseErrors: 5, Dropped: 2})
	if got := tr.total(); got != (plugin.SourceStats{LinesRead: 10, ParseErrors: 5, Dropped: 2}) {
		t.Errorf("total after first update = %v, want {10 5 2}", got)
	}

	// restart: all counters below last → base folds the old total {10,5,2}.
	tr.update(plugin.SourceStats{LinesRead: 3, ParseErrors: 1, Dropped: 0})
	// base = {10,5,2}, last = {3,1,0} → total = {13,6,2}.
	want := plugin.SourceStats{LinesRead: 13, ParseErrors: 6, Dropped: 2}
	if got := tr.total(); got != want {
		t.Errorf("total after reset = %v, want %v", got, want)
	}
	// total() must not mutate the tracker.
	if got := tr.total(); got != want {
		t.Errorf("total() mutated tracker: got %v, want %v", got, want)
	}
}

// ++++++++++++++++++++++++++ shouldWarn ++++++++++++++++++++++++++++++++++++++++++++++++

// TestSourceStatsShouldWarn — single calls on a fresh tracker (driven via update).
func TestSourceStatsShouldWarn(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		lines     int64
		parseErrs int64
		want      bool
	}{
		{"19 of 19 false (below floor)", 19, 19, false},
		{"20 of 20 true (reaches floor)", 20, 20, true},
		{"90 of 100 true (>= 90%)", 100, 90, true},
		{"89 of 100 false (below 90%)", 100, 89, false},
		{"20 errors with zero lines true", 0, 20, true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tr := &sourceStatsTracker{}
			tr.update(plugin.SourceStats{LinesRead: tc.lines, ParseErrors: tc.parseErrs, Dropped: 0})
			if got := tr.shouldWarn(); got != tc.want {
				t.Errorf("shouldWarn() = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestSourceStatsShouldWarn_SecondCallNoGrowth — after a warning, the same level
// without growth must not warn again (warnedAt blocks the repeat).
func TestSourceStatsShouldWarn_SecondCallNoGrowth(t *testing.T) {
	tr := &sourceStatsTracker{}
	tr.update(plugin.SourceStats{LinesRead: 20, ParseErrors: 20, Dropped: 0})

	if !tr.shouldWarn() {
		t.Error("first shouldWarn(20/20) = false, want true")
	}
	if tr.shouldWarn() {
		t.Error("second shouldWarn without growth = true, want false")
	}
}

// TestSourceStatsShouldWarn_RepeatFactor — warn at 20, then 199/199 false
// (did not grow 10x: 20*10=200 > 199), then 200/200 true (exactly the repeat factor).
func TestSourceStatsShouldWarn_RepeatFactor(t *testing.T) {
	tr := &sourceStatsTracker{}

	tr.update(plugin.SourceStats{LinesRead: 20, ParseErrors: 20, Dropped: 0})
	if !tr.shouldWarn() {
		t.Error("shouldWarn(20/20) = false, want true (initial warning)")
	}

	tr.update(plugin.SourceStats{LinesRead: 199, ParseErrors: 199, Dropped: 0})
	if tr.shouldWarn() {
		t.Error("shouldWarn(199/199) = true, want false (below repeat factor 200)")
	}

	tr.update(plugin.SourceStats{LinesRead: 200, ParseErrors: 200, Dropped: 0})
	if !tr.shouldWarn() {
		t.Error("shouldWarn(200/200) = false, want true (reached repeat factor)")
	}
}

// TestSourceStatsShouldWarn_AfterReset — after a reset warnedAt is zeroed, so
// 20/20 warns again.
func TestSourceStatsShouldWarn_AfterReset(t *testing.T) {
	tr := &sourceStatsTracker{}

	tr.update(plugin.SourceStats{LinesRead: 20, ParseErrors: 20, Dropped: 0})
	if !tr.shouldWarn() {
		t.Error("shouldWarn(20/20) = false, want true")
	}

	// reset: counters below last → warnedAt = 0
	tr.update(plugin.SourceStats{LinesRead: 5, ParseErrors: 5, Dropped: 0})
	if tr.shouldWarn() {
		t.Error("shouldWarn(5/5) after reset = true, want false (below floor)")
	}

	tr.update(plugin.SourceStats{LinesRead: 20, ParseErrors: 20, Dropped: 0})
	if !tr.shouldWarn() {
		t.Error("shouldWarn(20/20) after reset = false, want true (warnedAt was reset)")
	}
}

// ++++++++++++++++++++++++++ pollSourceStats +++++++++++++++++++++++++++++++++++++++++++

// TestPollSourceStats — happy path + recovery from panic in Stats() and Name().
func TestPollSourceStats(t *testing.T) {
	t.Parallel()

	t.Run("happy path", func(t *testing.T) {
		t.Parallel()
		src := &statsSource{name: "file:/var/log/access.log", st: plugin.SourceStats{LinesRead: 42, ParseErrors: 2, Dropped: 1}}

		name, st, ok := pollSourceStats(src)
		if !ok {
			t.Error("ok = false, want true")
		}
		if name != "file:/var/log/access.log" {
			t.Errorf("name = %q, want %q", name, "file:/var/log/access.log")
		}
		if st != (plugin.SourceStats{LinesRead: 42, ParseErrors: 2, Dropped: 1}) {
			t.Errorf("stats = %v, want {42 2 1}", st)
		}
	})

	t.Run("nil source", func(t *testing.T) {
		t.Parallel()
		var src plugin.Source

		name, st, ok := pollSourceStats(src)
		if ok {
			t.Error("ok = true, want false")
		}
		if name != "" {
			t.Errorf("name = %q, want empty", name)
		}
		if st != (plugin.SourceStats{}) {
			t.Errorf("stats = %v, want zero", st)
		}
	})

	t.Run("Stats panics", func(t *testing.T) {
		t.Parallel()
		src := &panicStatsSource{name: "boom"}

		name, st, ok := pollSourceStats(src)
		if ok {
			t.Error("ok = true, want false")
		}
		if name != "" {
			t.Errorf("name = %q, want empty", name)
		}
		if st != (plugin.SourceStats{}) {
			t.Errorf("stats = %v, want zero", st)
		}
	})

	t.Run("Name panics", func(t *testing.T) {
		t.Parallel()
		src := &panicNameSource{}

		name, st, ok := pollSourceStats(src)
		if ok {
			t.Error("ok = true, want false")
		}
		if name != "" {
			t.Errorf("name = %q, want empty", name)
		}
		if st != (plugin.SourceStats{}) {
			t.Errorf("stats = %v, want zero", st)
		}
	})
}
