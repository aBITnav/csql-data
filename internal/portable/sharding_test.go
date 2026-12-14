package portable

import (
	"strings"
	"testing"

	"github.com/aBITnav/csql-data/internal/conn"
)

func TestUUIDPrefixShardsAndCompositeCursorPredicates(t *testing.T) {
	s16 := BuildUUIDPrefixShards(1)
	if len(s16) != 16 || s16[0].Start != "00000000-0000-0000-0000-000000000000" || s16[15].End != "" {
		t.Fatalf("unexpected 16-shard UUID split: %+v", s16)
	}
	s256 := BuildUUIDPrefixShards(2)
	if len(s256) != 256 || s256[255].Prefix != "ff" || s256[255].End != "" {
		t.Fatalf("unexpected 256-shard UUID split: len=%d last=%+v", len(s256), s256[len(s256)-1])
	}
	w := UUIDRangeWhere(conn.EnginePostgres, "id", s16[0])
	if !strings.Contains(w, `"id" >= '00000000-0000-0000-0000-000000000000' AND "id" < '10000000-0000-0000-0000-000000000000'`) {
		t.Fatalf("unexpected UUID WHERE: %s", w)
	}

	pgPred, pgArgs, err := BuildCompositeCursorPredicate(conn.EnginePostgres, []string{"tenant_id", "order_id"}, []any{10, 500})
	if err != nil || pgPred != `("tenant_id", "order_id") > ($1, $2)` || len(pgArgs) != 2 {
		t.Fatalf("unexpected PG composite predicate: %s args=%v err=%v", pgPred, pgArgs, err)
	}

	msPred, msArgs, err := BuildCompositeCursorPredicate(conn.EngineSQLServer, []string{"TenantId", "OrderId"}, []any{10, 500})
	if err != nil || !strings.Contains(msPred, "([TenantId] > @p1) OR ([TenantId] = @p2 AND [OrderId] > @p3)") || len(msArgs) != 3 {
		t.Fatalf("unexpected SQL Server composite predicate: %s args=%v err=%v", msPred, msArgs, err)
	}
}
