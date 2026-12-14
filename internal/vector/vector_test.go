package vector

import (
	"strings"
	"testing"
)

func TestRunBenchmarkRecallAndZeroDowntimeDDL(t *testing.T) {
	rep := RunBenchmark(Options{
		Dims:      128,
		Rows:      600,
		Clusters:  12,
		Queries:   15,
		TopK:      10,
		IndexType: "hnsw",
		TableName: "agent_memory",
	})
	if rep.RecallAtK < 0.80 {
		t.Fatalf("expected high Recall@10 on clustered embeddings, got %.3f", rep.RecallAtK)
	}
	if !strings.Contains(rep.ZeroDowntimeDDL, "CREATE INDEX CONCURRENTLY") || !strings.Contains(rep.ZeroDowntimeDDL, "USING hnsw") {
		t.Fatalf("expected concurrent HNSW DDL, got:\n%s", rep.ZeroDowntimeDDL)
	}

	scannDDL := BuildZeroDowntimeVectorDDL("docs", 1536, "scann", 100, 1024)
	if !strings.Contains(scannDDL, "alloydb_scann") || !strings.Contains(scannDDL, "USING scann") {
		t.Fatalf("expected AlloyDB ScaNN DDL, got:\n%s", scannDDL)
	}
}
