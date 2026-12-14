package datagen

import (
	"fmt"
	"math"
	"strconv"
	"strings"

	"github.com/aBITnav/csql-data/internal/catalog"
)

// ParseByteSize parses human size strings like "512KB", "250MB", "10GB", "1.5TB", "50MB/s".
func ParseByteSize(raw string) (int64, error) {
	s := strings.TrimSpace(strings.ToUpper(raw))
	s = strings.TrimSuffix(s, "/S")
	s = strings.TrimSuffix(s, "PS")
	if s == "" || s == "0" {
		return 0, nil
	}

	units := []struct {
		suffix string
		mult   float64
	}{
		{"TIB", 1024 * 1024 * 1024 * 1024},
		{"TB", 1000 * 1000 * 1000 * 1000},
		{"GIB", 1024 * 1024 * 1024},
		{"GB", 1000 * 1000 * 1000},
		{"MIB", 1024 * 1024},
		{"MB", 1000 * 1000},
		{"KIB", 1024},
		{"KB", 1000},
		{"B", 1},
	}

	for _, u := range units {
		if strings.HasSuffix(s, u.suffix) {
			numStr := strings.TrimSpace(strings.TrimSuffix(s, u.suffix))
			v, err := strconv.ParseFloat(numStr, 64)
			if err != nil || v < 0 {
				return 0, fmt.Errorf("invalid byte size %q", raw)
			}
			return int64(math.Round(v * u.mult)), nil
		}
	}

	v, err := strconv.ParseFloat(s, 64)
	if err != nil || v < 0 {
		return 0, fmt.Errorf("invalid byte size %q (use e.g. 500MB, 10GB, 50MB/s)", raw)
	}
	return int64(math.Round(v)), nil
}

// FormatBytes formats byte sizes cleanly (e.g., 14.2 MiB, 2.5 GiB).
func FormatBytes(b int64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := int64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	suffixes := []string{"KiB", "MiB", "GiB", "TiB", "PiB"}
	if exp >= len(suffixes) {
		exp = len(suffixes) - 1
	}
	return fmt.Sprintf("%.2f %s", float64(b)/float64(div), suffixes[exp])
}

// TableSeedPlan describes how many rows and estimated bytes will be generated for one table.
type TableSeedPlan struct {
	Schema         string `json:"schema"`
	Table          string `json:"table"`
	Rows           int64  `json:"rows"`
	EstRowBytes    int64  `json:"estRowBytes"`
	EstTotalBytes  int64  `json:"estTotalBytes"`
	EstTotalHuman  string `json:"estTotalHuman"`
	IsChildTable   bool   `json:"isChildTable"`
}

// SeedPlan summarizes the complete topologically-ordered dataset generation plan.
type SeedPlan struct {
	TargetBytes   int64           `json:"targetBytes,omitempty"`
	TotalRows     int64           `json:"totalRows"`
	EstTotalBytes int64           `json:"estTotalBytes"`
	EstTotalHuman string          `json:"estTotalHuman"`
	HasFKCycle    bool            `json:"hasFkCycle"`
	Tables        []TableSeedPlan `json:"tables"`
}

// PlanOptions configures how rows are allocated across tables to satisfy `--size` or `--rows`.
type PlanOptions struct {
	TargetBytes  int64 // e.g. 10GB
	TargetRows   int64 // explicit total rows across tables (used if TargetBytes == 0)
	ChildFanout  int   // ratio of child-table rows per parent-table row (defaults to 4)
	MinRowBytes  int64 // optional padding floor per row for exact sizing tests
}

// BuildSeedPlan calculates topologically ordered per-table row counts to hit TargetBytes or TargetRows.
func BuildSeedPlan(tables []catalog.Table, opts PlanOptions) (SeedPlan, error) {
	if len(tables) == 0 {
		return SeedPlan{}, fmt.Errorf("at least one table is required to plan seed data")
	}
	if opts.ChildFanout <= 0 {
		opts.ChildFanout = 4
	}
	if opts.TargetBytes <= 0 && opts.TargetRows <= 0 {
		opts.TargetRows = 10_000
	}

	sorted, hasCycle := catalog.TopoSort(tables)
	weights := make([]int64, len(sorted))
	rowSizes := make([]int64, len(sorted))
	var totalWeight int64
	var weightedBytesPerUnit int64

	for i, t := range sorted {
		rb := catalog.EstimateRowBytes(t)
		if opts.MinRowBytes > rb {
			rb = opts.MinRowBytes
		}
		rowSizes[i] = rb
		w := int64(1)
		if len(t.ForeignKeys) > 0 {
			w = int64(opts.ChildFanout)
		}
		weights[i] = w
		totalWeight += w
		weightedBytesPerUnit += w * rb
	}

	var baseUnits float64
	if opts.TargetBytes > 0 && weightedBytesPerUnit > 0 {
		baseUnits = float64(opts.TargetBytes) / float64(weightedBytesPerUnit)
	} else {
		baseUnits = float64(opts.TargetRows) / float64(totalWeight)
	}
	if baseUnits < 1 {
		baseUnits = 1
	}

	plan := SeedPlan{
		TargetBytes: opts.TargetBytes,
		HasFKCycle:  hasCycle,
		Tables:      make([]TableSeedPlan, 0, len(sorted)),
	}

	for i, t := range sorted {
		rows := int64(math.Round(baseUnits * float64(weights[i])))
		if rows < 1 {
			rows = 1
		}
		estBytes := rows * rowSizes[i]
		plan.TotalRows += rows
		plan.EstTotalBytes += estBytes
		plan.Tables = append(plan.Tables, TableSeedPlan{
			Schema:        t.Schema,
			Table:         t.Name,
			Rows:          rows,
			EstRowBytes:   rowSizes[i],
			EstTotalBytes: estBytes,
			EstTotalHuman: FormatBytes(estBytes),
			IsChildTable:  len(t.ForeignKeys) > 0,
		})
	}
	plan.EstTotalHuman = FormatBytes(plan.EstTotalBytes)
	return plan, nil
}
