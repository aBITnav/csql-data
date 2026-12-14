package drift

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aBITnav/csql-data/internal/conn"
	"github.com/aBITnav/csql-data/internal/convert"
)

func TestDriftWatchAlertMetricsAndAutoRepair(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	srcH, err := conn.Open(ctx, "sqlite://"+filepath.Join(tmp, "src.db"), "", 2)
	if err != nil {
		t.Fatal(err)
	}
	defer srcH.Close()
	tgtH, err := conn.Open(ctx, "sqlite://"+filepath.Join(tmp, "tgt.db"), "", 2)
	if err != nil {
		t.Fatal(err)
	}
	defer tgtH.Close()

	ddl := `CREATE TABLE orders (id INTEGER PRIMARY KEY, status TEXT NOT NULL, amount INTEGER NOT NULL);`
	if _, err := srcH.DB.Exec(ddl); err != nil {
		t.Fatal(err)
	}
	if _, err := tgtH.DB.Exec(ddl); err != nil {
		t.Fatal(err)
	}

	// Source has 3 rows; Target is missing row 3 and has stale status on row 2
	if _, err := srcH.DB.Exec(`INSERT INTO orders VALUES (1,'paid',100),(2,'shipped',200),(3,'paid',300);`); err != nil {
		t.Fatal(err)
	}
	if _, err := tgtH.DB.Exec(`INSERT INTO orders VALUES (1,'paid',100),(2,'pending',200);`); err != nil {
		t.Fatal(err)
	}

	var (
		mu       sync.Mutex
		received []AlertPayload
	)
	webhookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var p AlertPayload
		if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		mu.Lock()
		received = append(received, p)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer webhookSrv.Close()

	watcher, err := NewWatcher(ctx, Options{
		SourceDB:     srcH.DB,
		SourceEng:    srcH.Target.Engine,
		SourceName:   srcH.Target.Database,
		TargetDB:     tgtH.DB,
		TargetEng:    tgtH.Target.Engine,
		ConvertOpts:  convert.DefaultOptions(),
		PollInterval: 10 * time.Millisecond,
		MaxCycles:    2,
		AutoRepair:   true,
		WebhookURL:   webhookSrv.URL,
	})
	if err != nil {
		t.Fatalf("NewWatcher failed: %v", err)
	}

	sum, err := watcher.Run(ctx)
	if err != nil {
		t.Fatalf("watcher.Run failed: %v", err)
	}
	if sum.CyclesCompleted != 2 || sum.CyclesWithDrift != 1 || sum.TotalAlertsSent != 1 {
		t.Fatalf("unexpected drift summary: %+v", sum)
	}
	if sum.TotalRowsHealed != 2 || !sum.LastAllMatched {
		t.Fatalf("expected 2 rows auto-healed and cycle 2 matched, got %+v", sum)
	}

	mu.Lock()
	if len(received) != 1 || received[0].TablesDiverged != 1 || received[0].RowsMismatched != 2 {
		t.Fatalf("unexpected webhook alert payload: %+v", received)
	}
	mu.Unlock()

	// Verify Prometheus /metrics and /status HTTP endpoints
	metricsSrv := httptest.NewServer(watcher.Handler())
	defer metricsSrv.Close()

	resp, err := http.Get(metricsSrv.URL + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	mText := string(body)
	for _, want := range []string{
		"csql_data_drift_checks_total 2",
		"csql_data_drift_events_total 1",
		"csql_data_drift_tables_diverged 0",
		"csql_data_drift_rows_repaired_total 2",
		"csql_data_drift_alerts_sent_total 1",
	} {
		if !strings.Contains(mText, want) {
			t.Fatalf("missing metric %q in:\n%s", want, mText)
		}
	}

	stResp, err := http.Get(metricsSrv.URL + "/status")
	if err != nil || stResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /status failed: err=%v", err)
	}
	stResp.Body.Close()
}
