package drift

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"sync"
	"time"

	"github.com/aBITnav/csql-data/internal/catalog"
	"github.com/aBITnav/csql-data/internal/conn"
	"github.com/aBITnav/csql-data/internal/convert"
	"github.com/aBITnav/csql-data/internal/verify"
)

// Options configures continuous dual-write drift monitoring (`csql-data drift-watch`).
type Options struct {
	SourceDB     *sql.DB
	SourceEng    conn.Engine
	SourceName   string
	TargetDB     *sql.DB
	TargetEng    conn.Engine
	ConvertOpts  convert.Options
	PollInterval time.Duration // default 5s
	MaxCycles    int           // 0 = run until ctx cancelled
	AutoRepair   bool          // automatically heal drifted rows on detection
	WebhookURL   string        // optional HTTP POST alert endpoint on divergence
	HTTPClient   *http.Client
	OnCycle      func(CycleSnapshot)
}

// CycleSnapshot records one drift-check pass across all monitored tables.
type CycleSnapshot struct {
	Cycle            int               `json:"cycle"`
	Timestamp        string            `json:"timestamp"`
	AllMatched       bool              `json:"allMatched"`
	TablesChecked    int               `json:"tablesChecked"`
	TablesDiverged   int               `json:"tablesDiverged"`
	RowsMismatched   int64             `json:"rowsMismatched"`
	RowsRepaired     int64             `json:"rowsRepaired"`
	WebhookDelivered bool              `json:"webhookDelivered,omitempty"`
	WebhookError     string            `json:"webhookError,omitempty"`
	Report           verify.DeepReport `json:"report"`
}

// AlertPayload is POSTed as JSON to WebhookURL whenever source/target drift is observed.
type AlertPayload struct {
	Event          string                  `json:"event"`
	Severity       string                  `json:"severity"`
	Timestamp      string                  `json:"timestamp"`
	Cycle          int                     `json:"cycle"`
	TablesDiverged int                     `json:"tablesDiverged"`
	RowsMismatched int64                   `json:"rowsMismatched"`
	RowsRepaired   int64                   `json:"rowsRepaired"`
	DivergedTables []verify.DeepTableReport `json:"divergedTables"`
}

// Summary aggregates all drift-watch cycles completed in a run.
type Summary struct {
	CyclesCompleted  int            `json:"cyclesCompleted"`
	CyclesWithDrift  int            `json:"cyclesWithDrift"`
	TotalAlertsSent  int            `json:"totalAlertsSent"`
	TotalRowsHealed  int64          `json:"totalRowsHealed"`
	LastAllMatched   bool           `json:"lastAllMatched"`
	DurationSec      float64        `json:"durationSeconds"`
	LastSnapshot     *CycleSnapshot `json:"lastSnapshot,omitempty"`
}

// Watcher maintains live thread-safe drift state and serves Prometheus `/metrics`, `/status`, and `/healthz`.
type Watcher struct {
	opts   Options
	tables []catalog.Table

	mu              sync.RWMutex
	checksTotal     int64
	driftEvents     int64
	alertsSent      int64
	alertsFailed    int64
	tablesDiverged  int
	rowsMismatched  int64
	rowsRepaired    int64
	lastSnapshot    *CycleSnapshot
}

// NewWatcher introspects monitored tables and constructs a live drift Watcher.
func NewWatcher(ctx context.Context, opts Options) (*Watcher, error) {
	if opts.SourceDB == nil || opts.TargetDB == nil {
		return nil, fmt.Errorf("both SourceDB and TargetDB are required")
	}
	if opts.PollInterval <= 0 {
		opts.PollInterval = 5 * time.Second
	}
	if opts.HTTPClient == nil {
		opts.HTTPClient = &http.Client{Timeout: 10 * time.Second}
	}
	ds, err := catalog.Introspect(ctx, opts.SourceDB, opts.SourceEng, opts.SourceName)
	if err != nil {
		return nil, fmt.Errorf("introspecting source tables: %w", err)
	}
	return &Watcher{opts: opts, tables: ds.Tables}, nil
}

// CheckOnce runs a single deep SHA-256 verification cycle, fires webhook alerts on drift, and updates metrics.
func (w *Watcher) CheckOnce(ctx context.Context, cycleNum int) (CycleSnapshot, error) {
	deepRep, err := verify.RunDeep(ctx, verify.DeepOptions{
		SourceDB:    w.opts.SourceDB,
		SourceEng:   w.opts.SourceEng,
		TargetDB:    w.opts.TargetDB,
		TargetEng:   w.opts.TargetEng,
		Tables:      w.tables,
		ConvertOpts: w.opts.ConvertOpts,
		Repair:      w.opts.AutoRepair,
		MaxDiffList: 50,
	})
	if err != nil {
		return CycleSnapshot{}, err
	}

	var diverged []verify.DeepTableReport
	var mismatched int64
	var unresolvedTables int
	for _, t := range deepRep.Tables {
		diffs := int64(len(t.MissingInTarget) + len(t.ExtraInTarget) + len(t.MismatchedKeys))
		hadDrift := !t.Matched || t.RepairedRows > 0 || diffs > 0
		if hadDrift {
			diverged = append(diverged, t)
			if diffs > 0 {
				mismatched += diffs
			} else {
				mismatched += t.RepairedRows
			}
		}
		if !t.Matched {
			unresolvedTables++
		}
	}

	driftDetected := len(diverged) > 0
	snap := CycleSnapshot{
		Cycle:          cycleNum,
		Timestamp:      time.Now().UTC().Format(time.RFC3339),
		AllMatched:     !driftDetected,
		TablesChecked:  len(deepRep.Tables),
		TablesDiverged: len(diverged),
		RowsMismatched: mismatched,
		RowsRepaired:   deepRep.TotalRepaired,
		Report:         deepRep,
	}

	if driftDetected && w.opts.WebhookURL != "" {
		alert := AlertPayload{
			Event:          "csql_data.drift_detected",
			Severity:       "CRITICAL",
			Timestamp:      snap.Timestamp,
			Cycle:          cycleNum,
			TablesDiverged: len(diverged),
			RowsMismatched: mismatched,
			RowsRepaired:   deepRep.TotalRepaired,
			DivergedTables: diverged,
		}
		if err := w.sendWebhook(ctx, alert); err != nil {
			snap.WebhookError = err.Error()
			w.mu.Lock()
			w.alertsFailed++
			w.mu.Unlock()
		} else {
			snap.WebhookDelivered = true
			w.mu.Lock()
			w.alertsSent++
			w.mu.Unlock()
		}
	}

	w.mu.Lock()
	w.checksTotal++
	if driftDetected {
		w.driftEvents++
	}
	w.tablesDiverged = unresolvedTables
	w.rowsMismatched = mismatched
	if unresolvedTables == 0 {
		w.rowsMismatched = 0
	}
	w.rowsRepaired += deepRep.TotalRepaired
	snapCopy := snap
	w.lastSnapshot = &snapCopy
	w.mu.Unlock()

	if w.opts.OnCycle != nil {
		w.opts.OnCycle(snap)
	}
	return snap, nil
}

// Run executes continuous drift verification until MaxCycles is reached or ctx is cancelled.
func (w *Watcher) Run(ctx context.Context) (Summary, error) {
	start := time.Now()
	var sum Summary
	for cycle := 1; ; cycle++ {
		snap, err := w.CheckOnce(ctx, cycle)
		if err != nil {
			return sum, err
		}
		sum.CyclesCompleted++
		if !snap.AllMatched {
			sum.CyclesWithDrift++
		}
		if snap.WebhookDelivered {
			sum.TotalAlertsSent++
		}
		sum.TotalRowsHealed += snap.RowsRepaired
		sum.LastAllMatched = snap.AllMatched
		sCopy := snap
		sum.LastSnapshot = &sCopy

		if w.opts.MaxCycles > 0 && cycle >= w.opts.MaxCycles {
			break
		}
		select {
		case <-ctx.Done():
			sum.DurationSec = round3(time.Since(start).Seconds())
			return sum, nil
		case <-time.After(w.opts.PollInterval):
		}
	}
	sum.DurationSec = round3(time.Since(start).Seconds())
	return sum, nil
}

func (w *Watcher) sendWebhook(ctx context.Context, payload AlertPayload) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.opts.WebhookURL, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "csql-data-drift-watch/5.0.0")
	resp, err := w.opts.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("webhook returned HTTP %d", resp.StatusCode)
	}
	return nil
}

// Handler exposes Prometheus `/metrics`, JSON `/status`, and `/healthz` for dual-write observability.
func (w *Watcher) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(rw http.ResponseWriter, _ *http.Request) {
		rw.Header().Set("Content-Type", "application/json")
		_, _ = rw.Write([]byte(`{"ok":true,"service":"csql-data-drift-watch"}`))
	})
	mux.HandleFunc("/status", func(rw http.ResponseWriter, _ *http.Request) {
		w.mu.RLock()
		snap := w.lastSnapshot
		checks := w.checksTotal
		drifts := w.driftEvents
		alerts := w.alertsSent
		w.mu.RUnlock()
		rw.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(rw).Encode(map[string]any{
			"checksTotal":  checks,
			"driftEvents":  drifts,
			"alertsSent":   alerts,
			"lastSnapshot": snap,
		})
	})
	mux.HandleFunc("/metrics", func(rw http.ResponseWriter, _ *http.Request) {
		w.mu.RLock()
		checks := w.checksTotal
		drifts := w.driftEvents
		alerts := w.alertsSent
		alertsFail := w.alertsFailed
		tDiv := w.tablesDiverged
		rMis := w.rowsMismatched
		rRep := w.rowsRepaired
		w.mu.RUnlock()

		rw.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		fmt.Fprintf(rw, "# HELP csql_data_drift_checks_total Total dual-write drift checks executed.\n")
		fmt.Fprintf(rw, "# TYPE csql_data_drift_checks_total counter\n")
		fmt.Fprintf(rw, "csql_data_drift_checks_total %d\n", checks)
		fmt.Fprintf(rw, "# HELP csql_data_drift_events_total Total cycles where drift was detected.\n")
		fmt.Fprintf(rw, "# TYPE csql_data_drift_events_total counter\n")
		fmt.Fprintf(rw, "csql_data_drift_events_total %d\n", drifts)
		fmt.Fprintf(rw, "# HELP csql_data_drift_tables_diverged Current number of diverged tables.\n")
		fmt.Fprintf(rw, "# TYPE csql_data_drift_tables_diverged gauge\n")
		fmt.Fprintf(rw, "csql_data_drift_tables_diverged %d\n", tDiv)
		fmt.Fprintf(rw, "# HELP csql_data_drift_rows_mismatched Current mismatched/missing rows detected.\n")
		fmt.Fprintf(rw, "# TYPE csql_data_drift_rows_mismatched gauge\n")
		fmt.Fprintf(rw, "csql_data_drift_rows_mismatched %d\n", rMis)
		fmt.Fprintf(rw, "# HELP csql_data_drift_rows_repaired_total Total rows automatically healed.\n")
		fmt.Fprintf(rw, "# TYPE csql_data_drift_rows_repaired_total counter\n")
		fmt.Fprintf(rw, "csql_data_drift_rows_repaired_total %d\n", rRep)
		fmt.Fprintf(rw, "# HELP csql_data_drift_alerts_sent_total Total webhook drift alerts delivered.\n")
		fmt.Fprintf(rw, "# TYPE csql_data_drift_alerts_sent_total counter\n")
		fmt.Fprintf(rw, "csql_data_drift_alerts_sent_total %d\n", alerts)
		fmt.Fprintf(rw, "# HELP csql_data_drift_alerts_failed_total Total webhook drift alerts that failed.\n")
		fmt.Fprintf(rw, "# TYPE csql_data_drift_alerts_failed_total counter\n")
		fmt.Fprintf(rw, "csql_data_drift_alerts_failed_total %d\n", alertsFail)
	})
	return mux
}

func round3(v float64) float64 { return math.Round(v*1000) / 1000 }
