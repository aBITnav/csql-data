package datagen

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"math/rand/v2"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aBITnav/csql-data/internal/catalog"
	"golang.org/x/time/rate"
)

// Throttle enforces target rows/sec (--tps) and/or bytes/sec (--rate) using smooth token buckets.
type Throttle struct {
	rowLimiter  *rate.Limiter
	byteLimiter *rate.Limiter
}

// NewThrottle creates a dual rate limiter. Pass 0 for unlimited on either dimension.
func NewThrottle(rowsPerSec float64, bytesPerSec int64) *Throttle {
	t := &Throttle{}
	if rowsPerSec > 0 {
		burst := int(math.Max(1, math.Min(rowsPerSec, 50_000)))
		t.rowLimiter = rate.NewLimiter(rate.Limit(rowsPerSec), burst)
	}
	if bytesPerSec > 0 {
		burst := int(math.Max(1024, math.Min(float64(bytesPerSec), 64*1024*1024)))
		t.byteLimiter = rate.NewLimiter(rate.Limit(bytesPerSec), burst)
	}
	return t
}

// Wait blocks until the requested rows and bytes are permitted under the configured throughput limits.
func (t *Throttle) Wait(ctx context.Context, rows int, nBytes int) error {
	if t == nil {
		return nil
	}
	if t.rowLimiter != nil && rows > 0 {
		rem := rows
		burst := t.rowLimiter.Burst()
		for rem > 0 {
			n := rem
			if n > burst {
				n = burst
			}
			if err := t.rowLimiter.WaitN(ctx, n); err != nil {
				return err
			}
			rem -= n
		}
	}
	if t.byteLimiter != nil && nBytes > 0 {
		rem := nBytes
		burst := t.byteLimiter.Burst()
		for rem > 0 {
			n := rem
			if n > burst {
				n = burst
			}
			if err := t.byteLimiter.WaitN(ctx, n); err != nil {
				return err
			}
			rem -= n
		}
	}
	return nil
}

// RowGenerator synthesizes realistic, schema-faithful, FK-consistent rows deterministically.
type RowGenerator struct {
	Table       catalog.Table
	ParentMaxID map[string]int64 // lowercase parent table -> max generated integer PK
	Skew        float64          // >0 applies power-law hot-key skew on foreign keys
	PadBytes    int              // optional padding for text/payload columns
	fkLookup    map[string]string
}

// NewRowGenerator prepares column-to-FK mappings for fast per-worker generation.
func NewRowGenerator(tbl catalog.Table, parentMax map[string]int64, skew float64, padBytes int) *RowGenerator {
	fkMap := make(map[string]string)
	for _, fk := range tbl.ForeignKeys {
		if len(fk.Columns) > 0 {
			fkMap[strings.ToLower(fk.Columns[0])] = strings.ToLower(fk.RefTable)
		}
	}
	return &RowGenerator{
		Table:       tbl,
		ParentMaxID: parentMax,
		Skew:        skew,
		PadBytes:    padBytes,
		fkLookup:    fkMap,
	}
}

var (
	sampleStatuses   = []string{"pending", "active", "completed", "cancelled", "refunded"}
	sampleCurrencies = []string{"USD", "EUR", "GBP", "INR", "JPY"}
	sampleFirstNames = []string{"Aarav", "Maya", "Liam", "Sofia", "Noah", "Priya", "Ethan", "Chloe"}
	sampleLastNames  = []string{"Sharma", "Patel", "Chen", "Miller", "Garcia", "Kim", "Davis", "Jha"}
)

// GenerateRow synthesizes one deterministic row for 1-based rowID and returns (values, approxBytes).
func (g *RowGenerator) GenerateRow(rng *rand.Rand, rowID int64) ([]any, int) {
	vals := make([]any, len(g.Table.Columns))
	approxBytes := 28

	for i, col := range g.Table.Columns {
		v, sz := g.genCell(rng, col, rowID)
		vals[i] = v
		approxBytes += sz
	}
	return vals, approxBytes
}

func (g *RowGenerator) genCell(rng *rand.Rand, col catalog.Column, rowID int64) (any, int) {
	lowerName := strings.ToLower(col.Name)
	dt := strings.ToLower(col.DataType)

	// 1. Primary key / auto-increment sequential ID
	if col.AutoIncrement || (len(g.Table.PrimaryKey) == 1 && strings.EqualFold(g.Table.PrimaryKey[0], col.Name)) {
		if strings.Contains(dt, "uuid") || strings.Contains(dt, "uniqueidentifier") {
			u := deterministicUUID(rng, rowID)
			return u, 36
		}
		if strings.Contains(dt, "char") || dt == "text" {
			s := fmt.Sprintf("%s_%d", g.Table.Name, rowID)
			return s, len(s)
		}
		return rowID, 8
	}

	// 2. Foreign key references valid parent row IDs (with optional hot-key skew)
	if refTbl, isFK := g.fkLookup[lowerName]; isFK {
		maxID := g.ParentMaxID[refTbl]
		if maxID <= 0 {
			maxID = 1000
		}
		id := pickFKID(rng, maxID, g.Skew)
		if strings.Contains(dt, "uuid") || strings.Contains(dt, "uniqueidentifier") {
			return deterministicUUID(rand.New(rand.NewPCG(uint64(id), 0x9e3779b97f4a7c15)), id), 36
		}
		return id, 8
	}

	// 3. Enums
	if len(col.EnumValues) > 0 {
		v := col.EnumValues[rng.IntN(len(col.EnumValues))]
		return v, len(v)
	}

	// 4. Type & semantic name generators
	switch {
	case strings.Contains(dt, "bool"), dt == "bit":
		return rng.IntN(2) == 1, 1
	case strings.Contains(dt, "uuid"), strings.Contains(dt, "uniqueidentifier"):
		u := deterministicUUID(rng, rowID)
		return u, 36
	case strings.Contains(dt, "tinyint"):
		return int64(rng.IntN(100)), 2
	case strings.Contains(dt, "smallint"):
		return int64(rng.IntN(10000)), 2
	case strings.Contains(dt, "bigint"), dt == "int8":
		return int64(rng.IntN(10_000_000) + 1), 8
	case strings.Contains(dt, "int"):
		return int64(rng.IntN(1_000_000) + 1), 4
	case strings.Contains(dt, "decimal"), strings.Contains(dt, "numeric"), strings.Contains(dt, "money"):
		v := math.Round((rng.Float64()*999.99+0.01)*100) / 100
		return v, 12
	case strings.Contains(dt, "float"), strings.Contains(dt, "double"), dt == "real":
		return math.Round(rng.Float64()*10000) / 100, 8
	case strings.Contains(dt, "timestamp"), strings.Contains(dt, "datetime"):
		ts := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).Add(time.Duration(rng.Int64N(365*86400)) * time.Second)
		return ts, 8
	case dt == "date":
		d := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).AddDate(0, 0, rng.IntN(365)).Format("2006-01-02")
		return d, 10
	case dt == "time":
		return fmt.Sprintf("%02d:%02d:%02d", rng.IntN(24), rng.IntN(60), rng.IntN(60)), 8
	case strings.Contains(dt, "json"):
		b, _ := json.Marshal(map[string]any{
			"seq":      rowID,
			"region":   "us-central1",
			"priority": rng.IntN(5) + 1,
			"tags":     []string{"synthetic", "loadtest"},
		})
		s := string(b)
		return s, len(s)
	case strings.Contains(dt, "bytea"), strings.Contains(dt, "blob"), strings.Contains(dt, "binary"):
		sz := 32
		if g.PadBytes > sz {
			sz = g.PadBytes
		}
		buf := make([]byte, sz)
		for i := range buf {
			buf[i] = byte(rng.IntN(256))
		}
		return buf, sz
	default:
		s := genSemanticString(rng, lowerName, rowID, col.Length, g.PadBytes)
		return s, len(s)
	}
}

func genSemanticString(rng *rand.Rand, colName string, rowID int64, maxLen int, padBytes int) string {
	var s string
	switch {
	case strings.Contains(colName, "email"):
		s = fmt.Sprintf("synth.user.%d@loadtest.example.com", rowID)
	case strings.Contains(colName, "status"), strings.Contains(colName, "state"):
		s = sampleStatuses[rng.IntN(len(sampleStatuses))]
	case strings.Contains(colName, "currency"):
		s = sampleCurrencies[rng.IntN(len(sampleCurrencies))]
	case strings.Contains(colName, "name"):
		s = sampleFirstNames[rng.IntN(len(sampleFirstNames))] + " " + sampleLastNames[rng.IntN(len(sampleLastNames))]
	case strings.Contains(colName, "sku"), strings.Contains(colName, "code"):
		s = fmt.Sprintf("SKU-%08d", rowID)
	default:
		s = fmt.Sprintf("val_%s_%d_%06x", colName, rowID, rng.Uint32()&0xffffff)
	}
	if padBytes > len(s) && (maxLen <= 0 || padBytes <= maxLen) {
		s += "_" + strings.Repeat("x", padBytes-len(s)-1)
	}
	if maxLen > 0 && len(s) > maxLen {
		s = s[:maxLen]
	}
	return s
}

func deterministicUUID(rng *rand.Rand, rowID int64) string {
	a := uint64(rowID) ^ rng.Uint64()
	b := rng.Uint64()
	return fmt.Sprintf("%08x-%04x-4%03x-8%03x-%012x",
		uint32(a>>32), uint16(a>>16), uint16(a)&0x0fff, uint16(b>>48)&0x0fff, b&0xffffffffffff)
}

func pickFKID(rng *rand.Rand, maxID int64, skew float64) int64 {
	if maxID <= 1 {
		return 1
	}
	if skew > 0 {
		// Power-law hot-key distribution: higher skew concentrates hits on low IDs
		u := rng.Float64()
		idx := int64(math.Pow(u, 1.0+skew) * float64(maxID))
		if idx < 0 {
			idx = 0
		}
		if idx >= maxID {
			idx = maxID - 1
		}
		return idx + 1
	}
	return rng.Int64N(maxID) + 1
}

// BatchWriter abstracts the sink for seeded batches (PostgreSQL COPY, MySQL/MSSQL batch INSERT, or file sink).
type BatchWriter interface {
	WriteBatch(ctx context.Context, tbl catalog.Table, rows [][]any) error
}

// SeedRunOptions controls concurrent, rate-limited bulk data seeding.
type SeedRunOptions struct {
	Tables      []catalog.Table
	Plan        SeedPlan
	Writer      BatchWriter
	Concurrency int
	BatchSize   int
	TargetTPS   float64 // rows/sec ceiling (0 = full speed)
	TargetRate  int64   // bytes/sec ceiling (0 = full speed)
	Seed        uint64
	Skew        float64
	PadBytes    int
	OnProgress  func(table string, rowsDone, totalRows int64, bytesDone int64)
}

// LatencyStats summarizes observed batch/operation latency percentiles in milliseconds.
type LatencyStats struct {
	Count  int     `json:"count"`
	MinMs  float64 `json:"minMs"`
	P50Ms  float64 `json:"p50Ms"`
	P90Ms  float64 `json:"p90Ms"`
	P95Ms  float64 `json:"p95Ms"`
	P99Ms  float64 `json:"p99Ms"`
	MaxMs  float64 `json:"maxMs"`
}

// SeedReport captures final throughput, volume, and latency telemetry for a seed run.
type SeedReport struct {
	RowsInserted   int64        `json:"rowsInserted"`
	BytesGenerated int64        `json:"bytesGenerated"`
	BytesHuman     string       `json:"bytesHuman"`
	DurationSec    float64      `json:"durationSeconds"`
	AchievedTPS    float64      `json:"achievedRowsPerSec"`
	AchievedMBps   float64      `json:"achievedMBPerSec"`
	BatchLatency   LatencyStats `json:"batchLatency"`
}

// RunSeed executes a topologically-ordered, multi-worker, rate-limited bulk data generation run.
func RunSeed(ctx context.Context, opts SeedRunOptions) (SeedReport, error) {
	if opts.Concurrency <= 0 {
		opts.Concurrency = 4
	}
	if opts.BatchSize <= 0 {
		opts.BatchSize = 1000
	}
	if opts.Seed == 0 {
		opts.Seed = 42
	}

	tblByName := make(map[string]catalog.Table, len(opts.Tables))
	for _, t := range opts.Tables {
		tblByName[strings.ToLower(t.Name)] = t
	}

	throttle := NewThrottle(opts.TargetTPS, opts.TargetRate)
	start := time.Now()

	var totalRows atomic.Int64
	var totalBytes atomic.Int64
	var latMu sync.Mutex
	var latSamples []float64

	parentMax := make(map[string]int64, len(opts.Plan.Tables))

	for _, tp := range opts.Plan.Tables {
		tbl, ok := tblByName[strings.ToLower(tp.Table)]
		if !ok {
			continue
		}
		rowGen := NewRowGenerator(tbl, parentMax, opts.Skew, opts.PadBytes)

		type chunk struct {
			startID int64
			count   int
		}
		jobs := make(chan chunk, opts.Concurrency*2)
		ctxRun, cancel := context.WithCancel(ctx)
		var firstErr error
		var errOnce sync.Once
		setErr := func(err error) {
			errOnce.Do(func() {
				firstErr = err
				cancel()
			})
		}

		var wg sync.WaitGroup
		for w := 0; w < opts.Concurrency; w++ {
			wg.Add(1)
			workerSeed := opts.Seed + uint64(w)*7919
			go func(seed uint64) {
				defer wg.Done()
				rng := rand.New(rand.NewPCG(seed, seed^0x517cc1b727220a95))
				for ch := range jobs {
					if ctxRun.Err() != nil {
						return
					}
					batch := make([][]any, ch.count)
					batchBytes := 0
					for i := 0; i < ch.count; i++ {
						r, sz := rowGen.GenerateRow(rng, ch.startID+int64(i))
						batch[i] = r
						batchBytes += sz
					}
					if err := throttle.Wait(ctxRun, ch.count, batchBytes); err != nil {
						setErr(err)
						return
					}
					bStart := time.Now()
					if err := opts.Writer.WriteBatch(ctxRun, tbl, batch); err != nil {
						setErr(err)
						return
					}
					durMs := float64(time.Since(bStart).Microseconds()) / 1000.0
					latMu.Lock()
					if len(latSamples) < 50_000 {
						latSamples = append(latSamples, durMs)
					}
					latMu.Unlock()

					curRows := totalRows.Add(int64(ch.count))
					curBytes := totalBytes.Add(int64(batchBytes))
					if opts.OnProgress != nil {
						opts.OnProgress(tbl.Name, curRows, opts.Plan.TotalRows, curBytes)
					}
				}
			}(workerSeed)
		}

		for id := int64(1); id <= tp.Rows; id += int64(opts.BatchSize) {
			cnt := opts.BatchSize
			if id+int64(cnt)-1 > tp.Rows {
				cnt = int(tp.Rows - id + 1)
			}
			select {
			case jobs <- chunk{startID: id, count: cnt}:
			case <-ctxRun.Done():
				break
			}
		}
		close(jobs)
		wg.Wait()
		cancel()

		if firstErr != nil {
			return SeedReport{}, firstErr
		}
		parentMax[strings.ToLower(tbl.Name)] = tp.Rows
	}

	elapsed := time.Since(start).Seconds()
	if elapsed <= 0 {
		elapsed = 0.0001
	}
	ins := totalRows.Load()
	byt := totalBytes.Load()

	return SeedReport{
		RowsInserted:   ins,
		BytesGenerated: byt,
		BytesHuman:     FormatBytes(byt),
		DurationSec:    round2(elapsed),
		AchievedTPS:    round2(float64(ins) / elapsed),
		AchievedMBps:   round2((float64(byt) / (1024 * 1024)) / elapsed),
		BatchLatency:   ComputeLatencyStats(latSamples),
	}, nil
}

// LoadOpFunc executes one read or write unit of work during sustained OLTP load testing.
type LoadOpFunc func(ctx context.Context, workerID int, isWrite bool) error

// LoadTestOptions configures sustained throughput load testing (`csql-data load`).
type LoadTestOptions struct {
	Duration    time.Duration
	Concurrency int
	TargetTPS   float64
	ReadRatio   float64 // 0.0..1.0 (remainder is write ratio)
	Profile     LoadProfile
	Op          LoadOpFunc
}

// LoadTestReport summarizes sustained OLTP load test throughput and latency percentiles.
type LoadTestReport struct {
	DurationSec  float64      `json:"durationSeconds"`
	TotalOps     int64        `json:"totalOps"`
	ReadOps      int64        `json:"readOps"`
	WriteOps     int64        `json:"writeOps"`
	ErrorCount   int64        `json:"errorCount"`
	AchievedTPS  float64      `json:"achievedTps"`
	Latency      LatencyStats `json:"latency"`
}

// RunLoadTest executes a sustained rate-controlled OLTP read/write workload across N workers.
func RunLoadTest(ctx context.Context, opts LoadTestOptions) (LoadTestReport, error) {
	if opts.Duration <= 0 {
		opts.Duration = 10 * time.Second
	}
	if opts.Concurrency <= 0 {
		opts.Concurrency = 8
	}
	if opts.ReadRatio < 0 {
		opts.ReadRatio = 0
	}
	if opts.ReadRatio > 1 {
		opts.ReadRatio = 1
	}
	if opts.Op == nil {
		return LoadTestReport{}, fmt.Errorf("load test operation callback is required")
	}

	runCtx, cancel := context.WithTimeout(ctx, opts.Duration)
	defer cancel()

	throttle := NewThrottle(opts.TargetTPS, 0)
	start := time.Now()
	if opts.Profile != "" && opts.Profile != ProfileSteady && opts.TargetTPS > 0 && throttle.rowLimiter != nil {
		go func() {
			ticker := time.NewTicker(100 * time.Millisecond)
			defer ticker.Stop()
			for {
				select {
				case <-runCtx.Done():
					return
				case <-ticker.C:
					p := time.Since(start).Seconds() / opts.Duration.Seconds()
					tps := TPSAtProgress(opts.Profile, opts.TargetTPS, p)
					throttle.rowLimiter.SetLimit(rate.Limit(tps))
				}
			}
		}()
	}

	var totalOps, readOps, writeOps, errOps atomic.Int64
	var latMu sync.Mutex
	var samples []float64

	var wg sync.WaitGroup
	for w := 0; w < opts.Concurrency; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			rng := rand.New(rand.NewPCG(uint64(id+1)*104729, 0xabcdef123456789))
			for runCtx.Err() == nil {
				if err := throttle.Wait(runCtx, 1, 0); err != nil {
					return
				}
				isWrite := rng.Float64() >= opts.ReadRatio
				t0 := time.Now()
				err := opts.Op(runCtx, id, isWrite)
				if runCtx.Err() != nil && err != nil {
					return
				}
				durMs := float64(time.Since(t0).Microseconds()) / 1000.0
				totalOps.Add(1)
				if isWrite {
					writeOps.Add(1)
				} else {
					readOps.Add(1)
				}
				if err != nil {
					errOps.Add(1)
				}
				latMu.Lock()
				if len(samples) < 100_000 {
					samples = append(samples, durMs)
				}
				latMu.Unlock()
			}
		}(w)
	}
	wg.Wait()

	elapsed := time.Since(start).Seconds()
	if elapsed <= 0 {
		elapsed = 0.0001
	}
	tot := totalOps.Load()
	return LoadTestReport{
		DurationSec: round2(elapsed),
		TotalOps:    tot,
		ReadOps:     readOps.Load(),
		WriteOps:    writeOps.Load(),
		ErrorCount:  errOps.Load(),
		AchievedTPS: round2(float64(tot) / elapsed),
		Latency:     ComputeLatencyStats(samples),
	}, nil
}

// ComputeLatencyStats computes sorted percentiles (min, p50, p90, p95, p99, max) in milliseconds.
func ComputeLatencyStats(samples []float64) LatencyStats {
	n := len(samples)
	if n == 0 {
		return LatencyStats{}
	}
	cp := append([]float64(nil), samples...)
	sort.Float64s(cp)
	pct := func(p float64) float64 {
		idx := int(math.Ceil(p*float64(n))) - 1
		if idx < 0 {
			idx = 0
		}
		if idx >= n {
			idx = n - 1
		}
		return round2(cp[idx])
	}
	return LatencyStats{
		Count: n,
		MinMs: round2(cp[0]),
		P50Ms: pct(0.50),
		P90Ms: pct(0.90),
		P95Ms: pct(0.95),
		P99Ms: pct(0.99),
		MaxMs: round2(cp[n-1]),
	}
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}
