package replay

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"strings"
	"sync"
	"time"

	"github.com/aBITnav/csql-data/internal/conn"
	"github.com/aBITnav/csql-data/internal/convert"
	"github.com/aBITnav/csql-data/internal/datagen"
)

// CapturedQuery represents one SQL statement captured from a source MySQL/SQL Server workload.
type CapturedQuery struct {
	SQL        string  `json:"sql"`
	DurationMs float64 `json:"durationMs,omitempty"`
}

// FailureSample captures a query that failed during target PostgreSQL shadow replay.
type FailureSample struct {
	SourceSQL     string `json:"sourceSql"`
	TranslatedSQL string `json:"translatedSql"`
	Error         string `json:"error"`
}

// Options configures SQL workload translation and shadow replay against a target DB.
type Options struct {
	SourceEngine conn.Engine
	TargetDB     *sql.DB
	TargetEngine conn.Engine
	Queries      []CapturedQuery
	Concurrency  int
	ReadOnly     bool // skip write/DDL statements during safe shadow replay
	Translate    bool // rewrite MySQL/T-SQL idioms to PostgreSQL SQL before replay
	TargetTPS    float64
}

// Report summarizes SQL compatibility rate, errors, and p50/p95/p99 latency comparison.
type Report struct {
	TotalQueries     int                  `json:"totalQueries"`
	Executed         int                  `json:"executed"`
	SkippedWrites    int                  `json:"skippedWrites,omitempty"`
	Succeeded        int                  `json:"succeeded"`
	Failed           int                  `json:"failed"`
	CompatibilityPct float64              `json:"compatibilityPercent"`
	SourceLatency    datagen.LatencyStats `json:"sourceBaselineLatency,omitempty"`
	TargetLatency    datagen.LatencyStats `json:"targetReplayLatency"`
	Failures         []FailureSample      `json:"failures,omitempty"`
}

// ParseQueryLog reads either JSONL (`{"sql":"...","durationMs":12.3}`) or line-delimited SQL text.
func ParseQueryLog(r io.Reader) ([]CapturedQuery, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	var out []CapturedQuery
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "--") || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "{") {
			var cq CapturedQuery
			if err := json.Unmarshal([]byte(line), &cq); err == nil && strings.TrimSpace(cq.SQL) != "" {
				out = append(out, cq)
				continue
			}
		}
		out = append(out, CapturedQuery{SQL: line})
	}
	return out, sc.Err()
}

// Run translates and replays a captured SQL workload against a target database concurrently.
func Run(ctx context.Context, opts Options) (Report, error) {
	if opts.Concurrency <= 0 {
		opts.Concurrency = 4
	}
	rep := Report{TotalQueries: len(opts.Queries)}
	if len(opts.Queries) == 0 {
		rep.CompatibilityPct = 100
		return rep, nil
	}

	var baseSamples []float64
	for _, q := range opts.Queries {
		if q.DurationMs > 0 {
			baseSamples = append(baseSamples, q.DurationMs)
		}
	}
	if len(baseSamples) > 0 {
		rep.SourceLatency = datagen.ComputeLatencyStats(baseSamples)
	}

	throttle := datagen.NewThrottle(opts.TargetTPS, 0)
	jobs := make(chan CapturedQuery, len(opts.Queries))
	for _, q := range opts.Queries {
		jobs <- q
	}
	close(jobs)

	var (
		mu      sync.Mutex
		latMs   []float64
		wg      sync.WaitGroup
	)

	workers := opts.Concurrency
	if workers > len(opts.Queries) {
		workers = len(opts.Queries)
	}

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for cq := range jobs {
				if ctx.Err() != nil {
					return
				}
				if opts.ReadOnly && isWriteStmt(cq.SQL) {
					mu.Lock()
					rep.SkippedWrites++
					mu.Unlock()
					continue
				}
				if err := throttle.Wait(ctx, 1, 0); err != nil {
					return
				}

				execSQL := cq.SQL
				if opts.Translate && opts.SourceEngine != opts.TargetEngine {
					execSQL = convert.TranslateQuery(opts.SourceEngine, cq.SQL, false)
					// Strip `public.` prefix when replaying locally against SQLite test targets
					if opts.TargetEngine == conn.EngineSQLite {
						execSQL = strings.ReplaceAll(execSQL, "public.", "")
					}
				}

				t0 := time.Now()
				var execErr error
				if isSelectLike(execSQL) {
					rows, err := opts.TargetDB.QueryContext(ctx, execSQL)
					if err != nil {
						execErr = err
					} else {
						for rows.Next() {
						}
						execErr = rows.Err()
						_ = rows.Close()
					}
				} else {
					_, execErr = opts.TargetDB.ExecContext(ctx, execSQL)
				}
				dur := float64(time.Since(t0).Microseconds()) / 1000.0

				mu.Lock()
				rep.Executed++
				latMs = append(latMs, dur)
				if execErr != nil {
					rep.Failed++
					if len(rep.Failures) < 25 {
						rep.Failures = append(rep.Failures, FailureSample{
							SourceSQL:     cq.SQL,
							TranslatedSQL: execSQL,
							Error:         execErr.Error(),
						})
					}
				} else {
					rep.Succeeded++
				}
				mu.Unlock()
			}
		}()
	}
	wg.Wait()

	rep.TargetLatency = datagen.ComputeLatencyStats(latMs)
	if rep.Executed > 0 {
		rep.CompatibilityPct = math.Round((float64(rep.Succeeded)/float64(rep.Executed))*10000) / 100
	} else {
		rep.CompatibilityPct = 100
	}
	return rep, nil
}

func isSelectLike(q string) bool {
	u := strings.ToUpper(strings.TrimSpace(q))
	return strings.HasPrefix(u, "SELECT") || strings.HasPrefix(u, "WITH") || strings.HasPrefix(u, "EXPLAIN")
}

func isWriteStmt(q string) bool {
	u := strings.ToUpper(strings.TrimSpace(q))
	for _, kw := range []string{"INSERT", "UPDATE", "DELETE", "DROP", "ALTER", "TRUNCATE", "CREATE", "MERGE"} {
		if strings.HasPrefix(u, kw+" ") || strings.HasPrefix(u, kw+"\t") || strings.HasPrefix(u, kw+"\n") {
			return true
		}
	}
	return false
}

// SummaryLine formats a crisp one-line summary of the shadow replay run.
func (r Report) SummaryLine() string {
	return fmt.Sprintf("Shadow Replay: %d/%d succeeded (%.1f%% compatible, %d writes skipped) | p50=%.2fms p95=%.2fms p99=%.2fms",
		r.Succeeded, r.Executed, r.CompatibilityPct, r.SkippedWrites,
		r.TargetLatency.P50Ms, r.TargetLatency.P95Ms, r.TargetLatency.P99Ms)
}
