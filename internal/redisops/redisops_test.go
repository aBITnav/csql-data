package redisops

import (
	"bufio"
	"context"
	"database/sql"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/aBITnav/csql-data/internal/storage"
	_ "modernc.org/sqlite"
)

// miniRedis is a real TCP RESP2 server for thorough offline race-testing of all Redis workflows.
type miniRedis struct {
	ln   net.Listener
	mu   sync.Mutex
	strs map[string]string
	hash map[string]map[string]string
	list map[string][]string
	sets map[string]map[string]bool
	zset map[string]map[string]float64
	pttl map[string]int64
}

func startMiniRedis(t *testing.T) (*miniRedis, string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	m := &miniRedis{
		ln:   ln,
		strs: map[string]string{},
		hash: map[string]map[string]string{},
		list: map[string][]string{},
		sets: map[string]map[string]bool{},
		zset: map[string]map[string]float64{},
		pttl: map[string]int64{},
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go m.serveConn(c)
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return m, "redis://" + ln.Addr().String()
}

func (m *miniRedis) serveConn(c net.Conn) {
	defer c.Close()
	r := bufio.NewReader(c)
	w := bufio.NewWriter(c)
	for {
		val, err := readRESP(r)
		if err != nil || len(val.Array) == 0 {
			return
		}
		cmd := strings.ToUpper(val.Array[0].Str)
		args := make([]string, len(val.Array)-1)
		for i := 1; i < len(val.Array); i++ {
			args[i-1] = val.Array[i].Str
		}
		m.handle(w, cmd, args)
		_ = w.Flush()
	}
}

func (m *miniRedis) handle(w *bufio.Writer, cmd string, args []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	switch cmd {
	case "PING":
		_, _ = w.WriteString("+PONG\r\n")
	case "AUTH", "SELECT":
		_, _ = w.WriteString("+OK\r\n")
	case "SET":
		m.strs[args[0]] = args[1]
		_, _ = w.WriteString("+OK\r\n")
	case "GET":
		if v, ok := m.strs[args[0]]; ok {
			_, _ = fmt.Fprintf(w, "$%d\r\n%s\r\n", len(v), v)
		} else {
			_, _ = w.WriteString("$-1\r\n")
		}
	case "HSET":
		if m.hash[args[0]] == nil {
			m.hash[args[0]] = map[string]string{}
		}
		for i := 1; i+1 < len(args); i += 2 {
			m.hash[args[0]][args[i]] = args[i+1]
		}
		_, _ = w.WriteString(":1\r\n")
	case "HGETALL":
		h := m.hash[args[0]]
		var flat []string
		for k, v := range h {
			flat = append(flat, k, v)
		}
		_ = writeRESPArray(w, flat)
	case "RPUSH":
		m.list[args[0]] = append(m.list[args[0]], args[1:]...)
		_, _ = fmt.Fprintf(w, ":%d\r\n", len(m.list[args[0]]))
	case "LRANGE":
		_ = writeRESPArray(w, m.list[args[0]])
	case "SADD":
		if m.sets[args[0]] == nil {
			m.sets[args[0]] = map[string]bool{}
		}
		for _, v := range args[1:] {
			m.sets[args[0]][v] = true
		}
		_, _ = w.WriteString(":1\r\n")
	case "SMEMBERS":
		var out []string
		for k := range m.sets[args[0]] {
			out = append(out, k)
		}
		_ = writeRESPArray(w, out)
	case "ZADD":
		if m.zset[args[0]] == nil {
			m.zset[args[0]] = map[string]float64{}
		}
		for i := 1; i+1 < len(args); i += 2 {
			sc, _ := strconv.ParseFloat(args[i], 64)
			m.zset[args[0]][args[i+1]] = sc
		}
		_, _ = w.WriteString(":1\r\n")
	case "ZRANGE":
		var out []string
		for mem, sc := range m.zset[args[0]] {
			out = append(out, mem, strconv.FormatFloat(sc, 'f', -1, 64))
		}
		_ = writeRESPArray(w, out)
	case "PEXPIRE":
		ms, _ := strconv.ParseInt(args[1], 10, 64)
		m.pttl[args[0]] = ms
		_, _ = w.WriteString(":1\r\n")
	case "PTTL":
		if ms, ok := m.pttl[args[0]]; ok {
			_, _ = fmt.Fprintf(w, ":%d\r\n", ms)
		} else {
			_, _ = w.WriteString(":-1\r\n")
		}
	case "DEL":
		k := args[0]
		delete(m.strs, k)
		delete(m.hash, k)
		delete(m.list, k)
		delete(m.sets, k)
		delete(m.zset, k)
		_, _ = w.WriteString(":1\r\n")
	case "TYPE":
		k := args[0]
		switch {
		case m.strs[k] != "":
			_, _ = w.WriteString("+string\r\n")
		case m.hash[k] != nil:
			_, _ = w.WriteString("+hash\r\n")
		case m.list[k] != nil:
			_, _ = w.WriteString("+list\r\n")
		case m.sets[k] != nil:
			_, _ = w.WriteString("+set\r\n")
		case m.zset[k] != nil:
			_, _ = w.WriteString("+zset\r\n")
		default:
			_, _ = w.WriteString("+none\r\n")
		}
	case "SCAN":
		seen := map[string]bool{}
		for k := range m.strs {
			seen[k] = true
		}
		for k := range m.hash {
			seen[k] = true
		}
		for k := range m.list {
			seen[k] = true
		}
		for k := range m.sets {
			seen[k] = true
		}
		for k := range m.zset {
			seen[k] = true
		}
		var keys []string
		for k := range seen {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		_, _ = w.WriteString("*2\r\n$1\r\n0\r\n")
		_ = writeRESPArray(w, keys)
	default:
		_, _ = fmt.Fprintf(w, "-ERR unknown cmd %s\r\n", cmd)
	}
}

func TestRedisLoadAuditMigrateArchiveAndSQLCacheWarm(t *testing.T) {
	ctx := context.Background()
	_, srcURI := startMiniRedis(t)
	_, tgtURI := startMiniRedis(t)

	// 1. Load 15 mixed-type keys with TTLs
	loadRep, err := Load(ctx, LoadOptions{URI: srcURI, Keys: 15, Prefix: "bench", ValueBytes: 64, TTLSeconds: 300})
	if err != nil || loadRep.KeysWritten != 15 {
		t.Fatalf("redis Load failed: rep=%+v err=%v", loadRep, err)
	}

	// Inject a big key without TTL + a hash containing raw email PII
	srcCl, err := Dial(ctx, srcURI)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = srcCl.Do("SET", "huge:blob", strings.Repeat("Z", 2048))
	_, _ = srcCl.Do("HSET", "session:u1", "email", "vip@secret.com", "tier", "gold")
	_ = srcCl.Close()

	// 2. Audit must catch big key, no-TTL keys, and PII leak!
	auditRep, err := Audit(ctx, srcURI, "*", 0, 1024)
	if err != nil {
		t.Fatalf("redis Audit failed: %v", err)
	}
	if auditRep.KeysScanned != 17 || len(auditRep.BigKeys) < 1 || auditRep.NoTTLCount < 2 || len(auditRep.PIIAlerts) < 1 {
		t.Fatalf("unexpected Redis audit report: %+v", auditRep)
	}

	// 3. Cross-cloud live Migrate (ElastiCache -> Memorystore) with --mask-pii
	migRep, err := Migrate(ctx, srcURI, tgtURI, "*", true, "salt-4")
	if err != nil {
		t.Fatalf("redis Migrate failed: %v", err)
	}
	if migRep.KeysMigrated != 17 || migRep.TTLsPreserved != 15 || migRep.PIIMasked < 1 {
		t.Fatalf("unexpected Redis migrate report: %+v", migRep)
	}
	tgtCl, _ := Dial(ctx, tgtURI)
	hVal, _ := tgtCl.Do("HGETALL", "session:u1")
	_ = tgtCl.Close()
	joined := fmt.Sprintf("%+v", hVal.Array)
	if strings.Contains(joined, "vip@secret.com") || !strings.Contains(joined, "@redacted.example.com") {
		t.Fatalf("expected PII masked in target Redis hash, got %s", joined)
	}

	// 4. Archive -> Restore into a third fresh Redis instance
	_, restoreURI := startMiniRedis(t)
	st, err := storage.Open(ctx, t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	archived, sha, err := Archive(ctx, srcURI, "*", st, true)
	if err != nil || archived != 17 || sha == "" {
		t.Fatalf("redis Archive failed: archived=%d sha=%q err=%v", archived, sha, err)
	}
	restored, err := Restore(ctx, st, restoreURI)
	if err != nil || restored != 17 {
		t.Fatalf("redis Restore failed: restored=%d err=%v", restored, err)
	}

	// 5. SQL -> Redis CacheWarm from live SQLite
	sqlDB, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer sqlDB.Close()
	_, _ = sqlDB.Exec(`CREATE TABLE products (sku TEXT PRIMARY KEY, name TEXT, price REAL); INSERT INTO products VALUES ('SKU-1','Widget',19.99),('SKU-2','Gadget',49.50);`)

	warmed, err := CacheWarm(ctx, CacheWarmOptions{
		DB:        sqlDB,
		Query:     "SELECT sku, name, price FROM products",
		KeyCol:    "sku",
		KeyPrefix: "prod",
		Format:    "json",
		TTLSec:    600,
		RedisURI:  restoreURI,
	})
	if err != nil || warmed != 2 {
		t.Fatalf("CacheWarm failed: warmed=%d err=%v", warmed, err)
	}
	rCl, _ := Dial(ctx, restoreURI)
	v, _ := rCl.Do("GET", "prod:SKU-1")
	_ = rCl.Close()
	if !strings.Contains(v.Str, "Widget") {
		t.Fatalf("expected warmed JSON in Redis for prod:SKU-1, got %q", v.Str)
	}
}
