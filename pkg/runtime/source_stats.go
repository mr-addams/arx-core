// ========================== pkg/runtime — per-source stats tracking ====================
//
//	WHAT IS HERE:
//	  - sourceStatsTracker — cumulative counter accumulator that tolerates a
//	    source restarting its own counters from zero (e.g. SIGHUP reload);
//	  - sourceStatsTracker.shouldWarn — heuristic that flags a source whose
//	    parse-failure rate is high enough to warn about;
//	  - pollSourceStats — safe snapshot of a plugin.Source's counters, recovering
//	    from a panic in a third-party Stats() implementation.
//
//	WHAT IS NOT HERE:
//	  - the stats loop itself (runStats in engine.go);
//	  - the warning log format (built inline in runStats).
//
//	shouldWarn records the last warned failure count on the tracker, so the same
//	bad source is not spammed on every tick; every other helper is pure.

package runtime

import "github.com/mr-addams/arx-core/pkg/plugin"

// WHY these thresholds exist:
//   - parseFailureMinLines: a handful of parse errors on a busy source is noise,
//     so we only warn once the absolute count clears a floor.
//   - parseFailureMinPercent: a low absolute count with a high percentage (e.g.
//     20 of 20 lines) is still worth flagging, so the percentage check catches
//     small-but-dead inputs.
//   - parseFailureRepeatFactor: a source that keeps failing is worth re-warning
//     only when its failure count grows by this factor, so a slowly rising rate
//     is not spammed every tick.
const (
	parseFailureMinLines     = 20 // absolute floor on ParseErrors before any warning
	parseFailureMinPercent   = 90 // minimum failure percentage (failed*100 vs lines*90)
	parseFailureRepeatFactor = 10 // re-warn only when failures grow by this factor
)

// sourceStatsTracker accumulates a source's counters across stats reports while
// tolerating the source restarting its own counters from zero.
//
// A restart (e.g. SIGHUP reload) makes LinesRead/ParseErrors/Dropped fall back
// to zero; without handling, the cumulative total would appear to shrink. The
// tracker detects the shrink, folds the previous total into base, and resumes
// counting from the new baseline.
type sourceStatsTracker struct {
	base, last plugin.SourceStats
	warnedAt   int64
}

// update folds cur into the running total and returns the cumulative base + cur
// per field.
//
// If any of the three fields of cur is below the previous last, the source
// restarted its counters from zero, so base absorbs the old total and warnedAt
// resets (a restarted source is judged afresh). last is then set to cur.
func (t *sourceStatsTracker) update(cur plugin.SourceStats) plugin.SourceStats {
	if cur.LinesRead < t.last.LinesRead ||
		cur.ParseErrors < t.last.ParseErrors ||
		cur.Dropped < t.last.Dropped {
		t.base.LinesRead += t.last.LinesRead
		t.base.ParseErrors += t.last.ParseErrors
		t.base.Dropped += t.last.Dropped
		t.warnedAt = 0
	}
	t.last = cur
	return t.total()
}

// total returns the running cumulative total (base + last) per field WITHOUT
// mutating the tracker.
//
// Used by runStats when a source's Stats() panics: the source is skipped for
// that report, but its cumulative contribution must still be folded into the
// [STATS] sums so ParseErrors/Dropped never shrink. update() returns the same
// value, so the two paths always agree.
func (t *sourceStatsTracker) total() plugin.SourceStats {
	return plugin.SourceStats{
		LinesRead:   t.base.LinesRead + t.last.LinesRead,
		ParseErrors: t.base.ParseErrors + t.last.ParseErrors,
		Dropped:     t.base.Dropped + t.last.Dropped,
	}
}

// shouldWarn reports whether the current source warrants a parse-failure warning.
//
// It reads t.last: failed = ParseErrors, lines = max(LinesRead, ParseErrors)
// (third-party sources may under-count LinesRead). It returns false when failed
// is below the floor, when failed is a small fraction of lines, or when the
// source has already warned and has not grown its failure count by the repeat
// factor. On a genuine warning it records warnedAt = failed.
func (t *sourceStatsTracker) shouldWarn() bool {
	failed := t.last.ParseErrors
	lines := t.last.LinesRead
	if failed > lines {
		lines = failed
	}
	if failed < parseFailureMinLines {
		return false
	}
	if failed*100 < lines*parseFailureMinPercent {
		return false
	}
	if t.warnedAt > 0 && failed < t.warnedAt*parseFailureRepeatFactor {
		return false
	}
	t.warnedAt = failed
	return true
}

// pollSourceStats returns (name, stats, true) for a plugin.Source, or
// ("", zero, false) if Name() or Stats() panics.
//
// A panic in a third-party source's Stats() happens inside the stats
// goroutine, so without the deferred recover it would propagate up through
// runStats and kill the process. The recover converts that into ok=false so
// the caller can skip the source for this report.
func pollSourceStats(src plugin.Source) (name string, st plugin.SourceStats, ok bool) {
	defer func() {
		if recover() != nil {
			name, st, ok = "", plugin.SourceStats{}, false
		}
	}()
	name = src.Name()
	st = src.Stats()
	ok = true
	return name, st, ok
}
