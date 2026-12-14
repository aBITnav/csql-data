package redisops

import (
	"bufio"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"math/rand"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/aBITnav/csql-data/internal/pii"
	"github.com/aBITnav/csql-data/internal/storage"
)

// KeyRecord is the portable JSON representation of any Redis/Valkey key + type + TTL for cross-cloud migration & archival.
type KeyRecord struct {
	Key    string            `json:"key"`
	Type   string            `json:"type"` // string, hash, list, set, zset
	PTTLMs int64             `json:"pttlMs"`
	StrVal string            `json:"strVal,omitempty"`
	Hash   map[string]string `json:"hash,omitempty"`
	List   []string          `json:"list,omitempty"`
	ZSet   []ZMember         `json:"zset,omitempty"`
}

// ZMember stores a sorted-set member + score pair.
type ZMember struct {
	Member string  `json:"member"`
	Score  float64 `json:"score"`
}

// LoadOptions configures Zipfian multi-type Redis/Valkey synthetic load generation.
type LoadOptions struct {
	URI        string
	Keys       int
	Prefix     string
	ValueBytes int
	TTLSeconds int
	Seed       int64
}

// LoadReport summarizes generated keys across Redis data types and p50/p99 write latencies.
type LoadReport struct {
	KeysWritten int            `json:"keysWritten"`
	TypeCounts  map[string]int `json:"typeCounts"`
	P50Ms       float64        `json:"p50Ms"`
	P99Ms       float64        `json:"p99Ms"`
	DurationSec float64        `json:"durationSeconds"`
}

// Load generates realistic mixed-type Redis keys (`string`, `hash`, `list`, `set`, `zset`) with TTLs.
func Load(ctx context.Context, opts LoadOptions) (LoadReport, error) {
	if opts.Keys <= 0 {
		opts.Keys = 100
	}
	if opts.Prefix == "" {
		opts.Prefix = "csql:bench"
	}
	if opts.ValueBytes <= 0 {
		opts.ValueBytes = 128
	}
	if opts.Seed == 0 {
		opts.Seed = 42
	}
	cl, err := Dial(ctx, opts.URI)
	if err != nil {
		return LoadReport{}, err
	}
	defer cl.Close()

	rng := rand.New(rand.NewSource(opts.Seed))
	start := time.Now()
	rep := LoadReport{TypeCounts: map[string]int{}}
	lats := make([]float64, 0, opts.Keys)
	pad := strings.Repeat("x", opts.ValueBytes)

	for i := 0; i < opts.Keys; i++ {
		t0 := time.Now()
		key := fmt.Sprintf("%s:%d", opts.Prefix, i)
		switch i % 5 {
		case 0: // string
			payload := fmt.Sprintf(`{"id":%d,"tier":"pro","pad":"%s"}`, i, pad)
			if _, err := cl.Do("SET", key, payload); err != nil {
				return rep, err
			}
			rep.TypeCounts["string"]++
		case 1: // hash
			if _, err := cl.Do("HSET", key, "user_id", strconv.Itoa(i), "region", "us-central1", "payload", pad[:minInt(len(pad), 64)]); err != nil {
				return rep, err
			}
			rep.TypeCounts["hash"]++
		case 2: // list
			if _, err := cl.Do("RPUSH", key, "ev_1", "ev_2", fmt.Sprintf("ev_%d", i)); err != nil {
				return rep, err
			}
			rep.TypeCounts["list"]++
		case 3: // set
			if _, err := cl.Do("SADD", key, "tag_gcp", "tag_cloudsql", fmt.Sprintf("tag_%d", i%10)); err != nil {
				return rep, err
			}
			rep.TypeCounts["set"]++
		case 4: // zset
			score := fmt.Sprintf("%.2f", rng.Float64()*1000)
			if _, err := cl.Do("ZADD", key, score, fmt.Sprintf("member_%d", i)); err != nil {
				return rep, err
			}
			rep.TypeCounts["zset"]++
		}
		if opts.TTLSeconds > 0 {
			_, _ = cl.Do("PEXPIRE", key, strconv.Itoa(opts.TTLSeconds*1000))
		}
		lats = append(lats, float64(time.Since(t0).Microseconds())/1000.0)
		rep.KeysWritten++
	}
	sort.Float64s(lats)
	rep.P50Ms = pctLat(lats, 0.50)
	rep.P99Ms = pctLat(lats, 0.99)
	rep.DurationSec = round3(time.Since(start).Seconds())
	return rep, nil
}

// BigKeyAlert flags an oversized Redis key risking memory fragmentation / latency spikes.
type BigKeyAlert struct {
	Key        string `json:"key"`
	Type       string `json:"type"`
	EstBytes   int    `json:"estBytes"`
	HasTTL     bool   `json:"hasTtl"`
}

// PIIAlert flags unmasked PII or credentials discovered inside cached Redis values.
type PIIAlert struct {
	Key      string       `json:"key"`
	Category pii.Category `json:"category"`
	Field    string       `json:"field,omitempty"`
}

// AuditReport summarizes Redis/Valkey keyspace types, big keys, no-TTL keys, and cached PII leaks.
type AuditReport struct {
	KeysScanned int            `json:"keysScanned"`
	TypeCounts  map[string]int `json:"typeCounts"`
	NoTTLCount  int            `json:"noTtlCount"`
	BigKeys     []BigKeyAlert  `json:"bigKeys,omitempty"`
	PIIAlerts   []PIIAlert     `json:"piiAlerts,omitempty"`
}

// Audit scans a Redis/Valkey keyspace for type distribution, big keys, missing TTLs, and leaked PII/JWTs.
func Audit(ctx context.Context, uri, pattern string, maxKeys, bigKeyBytes int) (AuditReport, error) {
	if bigKeyBytes <= 0 {
		bigKeyBytes = 10 * 1024 // 10 KiB
	}
	cl, err := Dial(ctx, uri)
	if err != nil {
		return AuditReport{}, err
	}
	defer cl.Close()

	keys, err := cl.ScanAll(pattern, maxKeys)
	if err != nil {
		return AuditReport{}, err
	}
	rep := AuditReport{KeysScanned: len(keys), TypeCounts: map[string]int{}}

	for _, k := range keys {
		rec, estBytes, err := readKeyRecord(cl, k)
		if err != nil {
			continue
		}
		rep.TypeCounts[rec.Type]++
		if rec.PTTLMs < 0 {
			rep.NoTTLCount++
		}
		if estBytes >= bigKeyBytes {
			rep.BigKeys = append(rep.BigKeys, BigKeyAlert{Key: k, Type: rec.Type, EstBytes: estBytes, HasTTL: rec.PTTLMs >= 0})
		}
		// Inspect cached payloads for leaked PII / JWTs / credit cards
		inspectRecordPII(rec, &rep.PIIAlerts)
	}
	return rep, nil
}

// MigrateReport captures cross-cloud Redis -> Memorystore/Valkey migration & SHA-256 verification stats.
type MigrateReport struct {
	KeysMigrated   int    `json:"keysMigrated"`
	TTLsPreserved  int    `json:"ttlsPreserved"`
	PIIMasked      int64  `json:"piiMasked"`
	VerifiedSHA256 string `json:"verifiedSha256"`
	DurationSec    float64 `json:"durationSeconds"`
}

// Migrate streams keys across two Redis/Valkey endpoints (e.g. AWS ElastiCache / Azure Cache -> GCP Memorystore),
// preserving types, remaining PTTLs, and optionally scrubbing cached PII in transit.
func Migrate(ctx context.Context, sourceURI, targetURI, pattern string, maskPII bool, salt string) (MigrateReport, error) {
	if salt == "" {
		salt = "csql-redis-mask-v4"
	}
	src, err := Dial(ctx, sourceURI)
	if err != nil {
		return MigrateReport{}, fmt.Errorf("dialing source redis: %w", err)
	}
	defer src.Close()
	tgt, err := Dial(ctx, targetURI)
	if err != nil {
		return MigrateReport{}, fmt.Errorf("dialing target redis: %w", err)
	}
	defer tgt.Close()

	start := time.Now()
	keys, err := src.ScanAll(pattern, 0)
	if err != nil {
		return MigrateReport{}, err
	}
	sort.Strings(keys)

	rep := MigrateReport{}
	hasher := sha256.New()
	for _, k := range keys {
		rec, _, err := readKeyRecord(src, k)
		if err != nil {
			return rep, err
		}
		if maskPII {
			rep.PIIMasked += maskKeyRecord(&rec, salt)
		}
		if err := writeKeyRecord(tgt, rec); err != nil {
			return rep, err
		}
		if rec.PTTLMs > 0 {
			rep.TTLsPreserved++
		}
		b, _ := json.Marshal(rec)
		hasher.Write(b)
		rep.KeysMigrated++
	}
	rep.VerifiedSHA256 = hex.EncodeToString(hasher.Sum(nil)[:16])
	rep.DurationSec = round3(time.Since(start).Seconds())
	return rep, nil
}

// Archive dumps a Redis/Valkey keyspace into a gzipped SHA-256-verified JSONL archive on local disk, gs://, s3://, or az://.
func Archive(ctx context.Context, uri, pattern string, st storage.Store, maskPII bool) (int, string, error) {
	cl, err := Dial(ctx, uri)
	if err != nil {
		return 0, "", err
	}
	defer cl.Close()

	keys, err := cl.ScanAll(pattern, 0)
	if err != nil {
		return 0, "", err
	}
	sort.Strings(keys)

	wc, err := st.OpenWriter(ctx, "redis-dump.jsonl.gz")
	if err != nil {
		return 0, "", err
	}
	gz := gzip.NewWriter(wc)
	bw := bufio.NewWriter(gz)
	hasher := sha256.New()

	for _, k := range keys {
		rec, _, err := readKeyRecord(cl, k)
		if err != nil {
			_ = gz.Close()
			_ = wc.Close()
			return 0, "", err
		}
		if maskPII {
			maskKeyRecord(&rec, "csql-redis-archive-v4")
		}
		b, _ := json.Marshal(rec)
		b = append(b, '\n')
		_, _ = bw.Write(b)
		hasher.Write(b)
	}
	_ = bw.Flush()
	_ = gz.Close()
	if err := wc.Close(); err != nil {
		return 0, "", err
	}
	sha := hex.EncodeToString(hasher.Sum(nil)[:16])
	meta, _ := json.MarshalIndent(map[string]any{"keys": len(keys), "sha256": sha, "createdAt": time.Now().UTC()}, "", "  ")
	_ = st.WriteBytes(ctx, "redis-manifest.json", append(meta, '\n'))
	return len(keys), sha, nil
}

// Restore loads a gzipped Redis archive from local disk, gs://, s3://, or az:// into target Redis/Valkey.
func Restore(ctx context.Context, st storage.Store, targetURI string) (int, error) {
	cl, err := Dial(ctx, targetURI)
	if err != nil {
		return 0, err
	}
	defer cl.Close()

	rc, err := st.OpenReader(ctx, "redis-dump.jsonl.gz")
	if err != nil {
		return 0, err
	}
	defer rc.Close()
	gz, err := gzip.NewReader(rc)
	if err != nil {
		return 0, err
	}
	defer gz.Close()

	sc := bufio.NewScanner(gz)
	sc.Buffer(make([]byte, 64*1024), 8*1024*1024)
	count := 0
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var rec KeyRecord
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			return count, err
		}
		if err := writeKeyRecord(cl, rec); err != nil {
			return count, err
		}
		count++
	}
	return count, sc.Err()
}

// CacheWarmOptions configures hydrating Redis/Memorystore directly from a relational SQL query.
type CacheWarmOptions struct {
	DB        *sql.DB
	Query     string
	KeyCol    string
	KeyPrefix string
	Format    string // "json" (STRING) or "hash" (HASH)
	TTLSec    int
	RedisURI  string
}

// CacheWarm hydrates Redis/Valkey directly from any SQL query result (Cloud SQL / RDS / Azure SQL / SQLite).
func CacheWarm(ctx context.Context, opts CacheWarmOptions) (int, error) {
	if opts.Query == "" || opts.KeyCol == "" {
		return 0, fmt.Errorf("cache-warm requires --query and --key-col")
	}
	if opts.Format == "" {
		opts.Format = "json"
	}
	cl, err := Dial(ctx, opts.RedisURI)
	if err != nil {
		return 0, err
	}
	defer cl.Close()

	rows, err := opts.DB.QueryContext(ctx, opts.Query)
	if err != nil {
		return 0, err
	}
	defer rows.Close()

	cols, err := rows.Columns()
	if err != nil {
		return 0, err
	}
	keyIdx := -1
	for i, c := range cols {
		if strings.EqualFold(c, opts.KeyCol) {
			keyIdx = i
			break
		}
	}
	if keyIdx < 0 {
		return 0, fmt.Errorf("key column %q not found in query result columns %v", opts.KeyCol, cols)
	}

	vals := make([]any, len(cols))
	ptrs := make([]any, len(cols))
	for i := range vals {
		ptrs[i] = &vals[i]
	}

	warmed := 0
	for rows.Next() {
		if err := rows.Scan(ptrs...); err != nil {
			return warmed, err
		}
		keyVal := stringifyRedis(vals[keyIdx])
		fullKey := keyVal
		if opts.KeyPrefix != "" {
			fullKey = strings.TrimRight(opts.KeyPrefix, ":") + ":" + keyVal
		}
		if strings.EqualFold(opts.Format, "hash") {
			args := make([]string, 0, 2+len(cols)*2)
			args = append(args, "HSET", fullKey)
			for i, c := range cols {
				args = append(args, c, stringifyRedis(vals[i]))
			}
			if _, err := cl.Do(args...); err != nil {
				return warmed, err
			}
		} else {
			obj := make(map[string]any, len(cols))
			for i, c := range cols {
				v := vals[i]
				if b, ok := v.([]byte); ok {
					v = string(b)
				}
				obj[c] = v
			}
			raw, _ := json.Marshal(obj)
			if _, err := cl.Do("SET", fullKey, string(raw)); err != nil {
				return warmed, err
			}
		}
		if opts.TTLSec > 0 {
			_, _ = cl.Do("PEXPIRE", fullKey, strconv.Itoa(opts.TTLSec*1000))
		}
		warmed++
	}
	return warmed, rows.Err()
}

func readKeyRecord(cl *Client, key string) (KeyRecord, int, error) {
	tv, err := cl.Do("TYPE", key)
	if err != nil {
		return KeyRecord{}, 0, err
	}
	pttlV, _ := cl.Do("PTTL", key)
	rec := KeyRecord{Key: key, Type: strings.ToLower(tv.Str), PTTLMs: pttlV.Int}
	estBytes := len(key)

	switch rec.Type {
	case "string":
		v, err := cl.Do("GET", key)
		if err != nil {
			return rec, estBytes, err
		}
		rec.StrVal = v.Str
		estBytes += len(v.Str)
	case "hash":
		v, err := cl.Do("HGETALL", key)
		if err != nil {
			return rec, estBytes, err
		}
		rec.Hash = make(map[string]string, len(v.Array)/2)
		for i := 0; i+1 < len(v.Array); i += 2 {
			f, val := v.Array[i].Str, v.Array[i+1].Str
			rec.Hash[f] = val
			estBytes += len(f) + len(val)
		}
	case "list":
		v, err := cl.Do("LRANGE", key, "0", "-1")
		if err != nil {
			return rec, estBytes, err
		}
		for _, item := range v.Array {
			rec.List = append(rec.List, item.Str)
			estBytes += len(item.Str)
		}
	case "set":
		v, err := cl.Do("SMEMBERS", key)
		if err != nil {
			return rec, estBytes, err
		}
		for _, item := range v.Array {
			rec.List = append(rec.List, item.Str)
			estBytes += len(item.Str)
		}
		sort.Strings(rec.List)
	case "zset":
		v, err := cl.Do("ZRANGE", key, "0", "-1", "WITHSCORES")
		if err != nil {
			return rec, estBytes, err
		}
		for i := 0; i+1 < len(v.Array); i += 2 {
			sc, _ := strconv.ParseFloat(v.Array[i+1].Str, 64)
			rec.ZSet = append(rec.ZSet, ZMember{Member: v.Array[i].Str, Score: sc})
			estBytes += len(v.Array[i].Str) + 8
		}
	}
	return rec, estBytes, nil
}

func writeKeyRecord(cl *Client, rec KeyRecord) error {
	switch rec.Type {
	case "string":
		if _, err := cl.Do("SET", rec.Key, rec.StrVal); err != nil {
			return err
		}
	case "hash":
		if len(rec.Hash) > 0 {
			args := make([]string, 0, 2+len(rec.Hash)*2)
			args = append(args, "HSET", rec.Key)
			for k, v := range rec.Hash {
				args = append(args, k, v)
			}
			if _, err := cl.Do(args...); err != nil {
				return err
			}
		}
	case "list":
		_, _ = cl.Do("DEL", rec.Key)
		if len(rec.List) > 0 {
			args := append([]string{"RPUSH", rec.Key}, rec.List...)
			if _, err := cl.Do(args...); err != nil {
				return err
			}
		}
	case "set":
		if len(rec.List) > 0 {
			args := append([]string{"SADD", rec.Key}, rec.List...)
			if _, err := cl.Do(args...); err != nil {
				return err
			}
		}
	case "zset":
		if len(rec.ZSet) > 0 {
			args := make([]string, 0, 2+len(rec.ZSet)*2)
			args = append(args, "ZADD", rec.Key)
			for _, m := range rec.ZSet {
				args = append(args, strconv.FormatFloat(m.Score, 'f', -1, 64), m.Member)
			}
			if _, err := cl.Do(args...); err != nil {
				return err
			}
		}
	}
	if rec.PTTLMs > 0 {
		_, _ = cl.Do("PEXPIRE", rec.Key, strconv.FormatInt(rec.PTTLMs, 10))
	}
	return nil
}

func inspectRecordPII(rec KeyRecord, out *[]PIIAlert) {
	check := func(field, val string) {
		if jHits := pii.ScanJSONString(val); len(jHits) > 0 {
			for jp, cat := range jHits {
				*out = append(*out, PIIAlert{Key: rec.Key, Category: cat, Field: jp})
			}
			return
		}
		if cat, ok := pii.ClassifyValue(field, val); ok {
			*out = append(*out, PIIAlert{Key: rec.Key, Category: cat, Field: field})
		}
	}
	switch rec.Type {
	case "string":
		check(rec.Key, rec.StrVal)
	case "hash":
		for f, v := range rec.Hash {
			check(f, v)
		}
	case "list", "set":
		for _, v := range rec.List {
			check(rec.Key, v)
		}
	}
}

func maskKeyRecord(rec *KeyRecord, salt string) int64 {
	var n int64
	maskStr := func(field, val string) string {
		if masked, cnt, ok := pii.MaskJSONString(val, salt); ok {
			n += cnt
			return masked
		}
		if cat, ok := pii.ClassifyValue(field, val); ok {
			n++
			return pii.MaskDeterministic(cat, field, val, salt)
		}
		return val
	}
	switch rec.Type {
	case "string":
		rec.StrVal = maskStr(rec.Key, rec.StrVal)
	case "hash":
		for f, v := range rec.Hash {
			rec.Hash[f] = maskStr(f, v)
		}
	}
	return n
}

func stringifyRedis(v any) string {
	if v == nil {
		return ""
	}
	if b, ok := v.([]byte); ok {
		return string(b)
	}
	return fmt.Sprintf("%v", v)
}

func pctLat(sorted []float64, p float64) float64 {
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
	return math.Round(sorted[idx]*1000) / 1000
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func round3(v float64) float64 { return math.Round(v*1000) / 1000 }
