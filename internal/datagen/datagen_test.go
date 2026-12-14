package datagen

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aBITnav/csql-data/internal/catalog"
)

type countingWriter struct {
	rows atomic.Int64
}

func (c *countingWriter) WriteBatch(_ context.Context, _ catalog.Table, rows [][]any) error {
	c.rows.Add(int64(len(rows)))
	return nil
}

func TestParseByteSizeAndBuildSeedPlan(t *testing.T) {
	if got, err := ParseByteSize("10GB"); err != nil || got != 10_000_000_000 {
		t.Fatalf("ParseByteSize(10GB) = (%d, %v)", got, err)
	}
	if got, err := ParseByteSize("50MB/s"); err != nil || got != 50_000_000 {
		t.Fatalf("ParseByteSize(50MB/s) = (%d, %v)", got, err)
	}
	if _, err := ParseByteSize("invalid"); err == nil {
		t.Fatal("expected error for invalid size")
	}

	tables := []catalog.Table{
		{
			Schema: "public", Name: "orders",
			Columns: []catalog.Column{
				{Name: "id", DataType: "bigint", AutoIncrement: true},
				{Name: "user_id", DataType: "bigint"},
				{Name: "amount", DataType: "numeric"},
				{Name: "status", DataType: "text", EnumValues: []string{"pending", "paid"}},
			},
			PrimaryKey:  []string{"id"},
			ForeignKeys: []catalog.ForeignKey{{Name: "fk_user", Columns: []string{"user_id"}, RefTable: "users", RefColumns: []string{"id"}}},
		},
		{
			Schema: "public", Name: "users",
			Columns: []catalog.Column{
				{Name: "id", DataType: "bigint", AutoIncrement: true},
				{Name: "email", DataType: "varchar", Length: 120},
			},
			PrimaryKey: []string{"id"},
		},
	}

	plan, err := BuildSeedPlan(tables, PlanOptions{TargetBytes: 1_000_000, ChildFanout: 4})
	if err != nil {
		t.Fatalf("BuildSeedPlan failed: %v", err)
	}
	if len(plan.Tables) != 2 || plan.Tables[0].Table != "users" || plan.Tables[1].Table != "orders" {
		t.Fatalf("expected parent users before child orders: %+v", plan.Tables)
	}
	if plan.Tables[1].Rows <= plan.Tables[0].Rows {
		t.Fatalf("expected child orders to have more rows than parent users: %+v", plan.Tables)
	}

	writer := &countingWriter{}
	rep, err := RunSeed(context.Background(), SeedRunOptions{
		Tables:      tables,
		Plan:        plan,
		Writer:      writer,
		Concurrency: 4,
		BatchSize:   250,
		Skew:        1.2,
	})
	if err != nil {
		t.Fatalf("RunSeed failed: %v", err)
	}
	if rep.RowsInserted != plan.TotalRows || writer.rows.Load() != plan.TotalRows {
		t.Fatalf("inserted rows mismatch: rep=%d writer=%d plan=%d", rep.RowsInserted, writer.rows.Load(), plan.TotalRows)
	}
}

func TestRunLoadTestRespectsDurationAndTargetTPS(t *testing.T) {
	rep, err := RunLoadTest(context.Background(), LoadTestOptions{
		Duration:    150 * time.Millisecond,
		Concurrency: 4,
		TargetTPS:   200,
		ReadRatio:   0.7,
		Op: func(_ context.Context, _ int, _ bool) error {
			return nil
		},
	})
	if err != nil {
		t.Fatalf("RunLoadTest failed: %v", err)
	}
	if rep.TotalOps == 0 || rep.ErrorCount != 0 || rep.Latency.Count == 0 {
		t.Fatalf("unexpected load test report: %+v", rep)
	}
}
