package vector

import (
	"fmt"
	"math"
	"math/rand"
	"sort"
	"strings"
	"time"
)

// Options configures synthetic clustered embedding generation & ANN recall/latency benchmarking.
type Options struct {
	Dims          int     // vector dimensions (e.g. 128, 768, 1536, 3072)
	Rows          int     // corpus size
	Clusters      int     // semantic clusters (realistic clustered embeddings vs uniform noise)
	Queries       int     // number of top-K benchmark queries
	TopK          int     // K for Recall@K
	IndexType     string  // hnsw, ivfflat, scann
	TableName     string  // target table for generated zero-downtime DDL
	Seed          int64
}

// BenchmarkReport captures exact vs approximate ANN recall@K, p50/p95/p99 latency, and zero-downtime DDL.
type BenchmarkReport struct {
	Dims                 int     `json:"dims"`
	Rows                 int     `json:"rows"`
	Clusters             int     `json:"clusters"`
	Queries              int     `json:"queries"`
	TopK                 int     `json:"topK"`
	IndexType            string  `json:"indexType"`
	ExactP50Ms           float64 `json:"exactP50Ms"`
	ExactP99Ms           float64 `json:"exactP99Ms"`
	ApproxP50Ms          float64 `json:"approxP50Ms"`
	ApproxP99Ms          float64 `json:"approxP99Ms"`
	RecallAtK            float64 `json:"recallAtK"`
	SpeedupFactor        float64 `json:"speedupFactor"`
	EstIndexMemoryMB     float64 `json:"estIndexMemoryMb"`
	RecommendedWorkMemMB int     `json:"recommendedMaintenanceWorkMemMb"`
	ZeroDowntimeDDL      string  `json:"zeroDowntimeDdl"`
}

// RunBenchmark generates L2-normalized clustered embeddings, benchmarks brute-force exact cosine
// vs. centroid-probed ANN search (IVFFlat/HNSW/ScaNN model), computes Recall@K and p99 latencies,
// and emits production zero-downtime PostgreSQL/AlloyDB vector index DDL.
func RunBenchmark(opts Options) BenchmarkReport {
	if opts.Dims <= 0 {
		opts.Dims = 768
	}
	if opts.Rows <= 0 {
		opts.Rows = 2000
	}
	if opts.Clusters <= 0 {
		opts.Clusters = int(math.Max(4, math.Sqrt(float64(opts.Rows))))
	}
	if opts.Queries <= 0 {
		opts.Queries = 25
	}
	if opts.TopK <= 0 {
		opts.TopK = 10
	}
	if opts.IndexType == "" {
		opts.IndexType = "hnsw"
	}
	if opts.TableName == "" {
		opts.TableName = "embeddings"
	}
	if opts.Seed == 0 {
		opts.Seed = 2026
	}

	rng := rand.New(rand.NewSource(opts.Seed))

	// 1. Build cluster centroids (L2-normalized)
	centroids := make([][]float32, opts.Clusters)
	for c := 0; c < opts.Clusters; c++ {
		centroids[c] = randomUnitVec(rng, opts.Dims)
	}

	// 2. Generate clustered corpus embeddings + inverted cluster lists
	corpus := make([][]float32, opts.Rows)
	lists := make([][]int, opts.Clusters)
	for i := 0; i < opts.Rows; i++ {
		cid := i % opts.Clusters
		v := make([]float32, opts.Dims)
		var norm float64
		for d := 0; d < opts.Dims; d++ {
			val := centroids[cid][d] + float32(rng.NormFloat64()*0.18)
			v[d] = val
			norm += float64(val) * float64(val)
		}
		inv := float32(1.0 / math.Sqrt(norm))
		for d := 0; d < opts.Dims; d++ {
			v[d] *= inv
		}
		corpus[i] = v
		lists[cid] = append(lists[cid], i)
	}

	// Probes tuned by index type
	probes := 3
	switch strings.ToLower(opts.IndexType) {
	case "hnsw", "scann":
		probes = int(math.Max(4, float64(opts.Clusters)*0.25))
	case "ivfflat":
		probes = int(math.Max(2, float64(opts.Clusters)*0.15))
	}
	if probes > opts.Clusters {
		probes = opts.Clusters
	}

	exactLat := make([]float64, 0, opts.Queries)
	approxLat := make([]float64, 0, opts.Queries)
	var recallSum float64

	type scored struct {
		id    int
		score float32
	}

	for q := 0; q < opts.Queries; q++ {
		// Query near a random centroid
		base := centroids[rng.Intn(opts.Clusters)]
		qvec := make([]float32, opts.Dims)
		var norm float64
		for d := 0; d < opts.Dims; d++ {
			val := base[d] + float32(rng.NormFloat64()*0.15)
			qvec[d] = val
			norm += float64(val) * float64(val)
		}
		inv := float32(1.0 / math.Sqrt(norm))
		for d := 0; d < opts.Dims; d++ {
			qvec[d] *= inv
		}

		// Exact cosine search
		t0 := time.Now()
		all := make([]scored, opts.Rows)
		for i, v := range corpus {
			all[i] = scored{id: i, score: dot(qvec, v)}
		}
		sort.Slice(all, func(i, j int) bool { return all[i].score > all[j].score })
		exactLat = append(exactLat, float64(time.Since(t0).Microseconds())/1000.0)

		k := opts.TopK
		if k > len(all) {
			k = len(all)
		}
		exactSet := make(map[int]bool, k)
		for i := 0; i < k; i++ {
			exactSet[all[i].id] = true
		}

		// Approximate centroid-probed search
		t1 := time.Now()
		cScores := make([]scored, opts.Clusters)
		for cid, cent := range centroids {
			cScores[cid] = scored{id: cid, score: dot(qvec, cent)}
		}
		sort.Slice(cScores, func(i, j int) bool { return cScores[i].score > cScores[j].score })

		cand := make([]scored, 0, opts.Rows/opts.Clusters*probes)
		for p := 0; p < probes; p++ {
			for _, id := range lists[cScores[p].id] {
				cand = append(cand, scored{id: id, score: dot(qvec, corpus[id])})
			}
		}
		sort.Slice(cand, func(i, j int) bool { return cand[i].score > cand[j].score })
		approxLat = append(approxLat, float64(time.Since(t1).Microseconds())/1000.0)

		hits := 0
		limit := k
		if limit > len(cand) {
			limit = len(cand)
		}
		for i := 0; i < limit; i++ {
			if exactSet[cand[i].id] {
				hits++
			}
		}
		recallSum += float64(hits) / float64(k)
	}

	sort.Float64s(exactLat)
	sort.Float64s(approxLat)

	// Memory estimate: 4 bytes/float * dims * rows * graph overhead (~1.6x for HNSW, ~1.1x IVFFlat)
	rawVecBytes := float64(opts.Rows) * float64(opts.Dims) * 4.0
	overhead := 1.65
	if strings.EqualFold(opts.IndexType, "ivfflat") {
		overhead = 1.15
	}
	estMemMB := (rawVecBytes * overhead) / (1024 * 1024)
	recWorkMem := int(math.Max(256, math.Ceil(estMemMB*1.5)))

	exactP50 := pct(exactLat, 0.50)
	approxP50 := pct(approxLat, 0.50)
	speedup := 1.0
	if approxP50 > 0 {
		speedup = exactP50 / approxP50
	}

	return BenchmarkReport{
		Dims:                 opts.Dims,
		Rows:                 opts.Rows,
		Clusters:             opts.Clusters,
		Queries:              opts.Queries,
		TopK:                 opts.TopK,
		IndexType:            strings.ToLower(opts.IndexType),
		ExactP50Ms:           round3(exactP50),
		ExactP99Ms:           round3(pct(exactLat, 0.99)),
		ApproxP50Ms:          round3(approxP50),
		ApproxP99Ms:          round3(pct(approxLat, 0.99)),
		RecallAtK:            round3(recallSum / float64(opts.Queries)),
		SpeedupFactor:        round3(speedup),
		EstIndexMemoryMB:     round3(estMemMB),
		RecommendedWorkMemMB: recWorkMem,
		ZeroDowntimeDDL:      BuildZeroDowntimeVectorDDL(opts.TableName, opts.Dims, opts.IndexType, opts.Clusters, recWorkMem),
	}
}

// BuildZeroDowntimeVectorDDL emits lock-safe pgvector/AlloyDB ScaNN index creation SQL.
func BuildZeroDowntimeVectorDDL(table string, dims int, indexType string, clusters int, workMemMB int) string {
	var b strings.Builder
	b.WriteString("-- =============================================================================\n")
	fmt.Fprintf(&b, "-- Zero-Downtime Vector Index DDL (%s, %d dims) generated by csql-data vector\n", strings.ToUpper(indexType), dims)
	b.WriteString("-- =============================================================================\n")
	b.WriteString("CREATE EXTENSION IF NOT EXISTS vector;\n")
	fmt.Fprintf(&b, "SET maintenance_work_mem = '%dMB';\n", workMemMB)
	b.WriteString("SET max_parallel_maintenance_workers = 4;\n\n")
	fmt.Fprintf(&b, "CREATE TABLE IF NOT EXISTS %q (\n  id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,\n  doc_id TEXT NOT NULL,\n  metadata JSONB,\n  embedding vector(%d) NOT NULL\n);\n\n", table, dims)

	switch strings.ToLower(indexType) {
	case "ivfflat":
		fmt.Fprintf(&b, "-- Build concurrently AFTER bulk COPY load (no write lock):\nCREATE INDEX CONCURRENTLY IF NOT EXISTS %q\n  ON %q USING ivfflat (embedding vector_cosine_ops)\n  WITH (lists = %d);\n", table+"_embedding_ivfflat_idx", table, clusters)
	case "scann":
		b.WriteString("CREATE EXTENSION IF NOT EXISTS alloydb_scann;\n")
		fmt.Fprintf(&b, "-- AlloyDB ScaNN index (concurrent, lock-free):\nCREATE INDEX CONCURRENTLY IF NOT EXISTS %q\n  ON %q USING scann (embedding cosine)\n  WITH (num_leaves = %d, quantizer = 'sq8');\n", table+"_embedding_scann_idx", table, clusters)
	default:
		fmt.Fprintf(&b, "-- Build HNSW concurrently (prevents AccessExclusiveLock on live agent traffic):\nCREATE INDEX CONCURRENTLY IF NOT EXISTS %q\n  ON %q USING hnsw (embedding vector_cosine_ops)\n  WITH (m = 16, ef_construction = 128);\n", table+"_embedding_hnsw_idx", table)
	}
	return b.String()
}

func randomUnitVec(rng *rand.Rand, dims int) []float32 {
	v := make([]float32, dims)
	var norm float64
	for i := 0; i < dims; i++ {
		val := float32(rng.NormFloat64())
		v[i] = val
		norm += float64(val) * float64(val)
	}
	inv := float32(1.0 / math.Sqrt(norm))
	for i := 0; i < dims; i++ {
		v[i] *= inv
	}
	return v
}

func dot(a, b []float32) float32 {
	var sum float32
	for i := range a {
		sum += a[i] * b[i]
	}
	return sum
}

func pct(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	idx := int(math.Ceil(float64(len(sorted))*p)) - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return sorted[idx]
}

func round3(v float64) float64 { return math.Round(v*1000) / 1000 }
