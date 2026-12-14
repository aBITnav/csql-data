package a2a

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aBITnav/csql-data/internal/appscan"
	"github.com/aBITnav/csql-data/internal/catalog"
	"github.com/aBITnav/csql-data/internal/conn"
	"github.com/aBITnav/csql-data/internal/convert"
	"github.com/aBITnav/csql-data/internal/impact"
	"github.com/aBITnav/csql-data/internal/preflight"
	"github.com/aBITnav/csql-data/internal/vector"
)

// TaskState follows Google's Agent2Agent (A2A) async task lifecycle.
type TaskState string

const (
	StateSubmitted TaskState = "submitted"
	StateWorking   TaskState = "working"
	StateCompleted TaskState = "completed"
	StateFailed    TaskState = "failed"
	StateCanceled  TaskState = "canceled"
)

// TaskEvent records a state transition with timestamp for A2A history & SSE streaming.
type TaskEvent struct {
	Timestamp time.Time `json:"timestamp"`
	State     TaskState `json:"state"`
	Message   string    `json:"message"`
}

// Task represents an asynchronous long-running csql-data job orchestrated by an external AI agent (ADK / Vertex AI).
type Task struct {
	ID        string         `json:"id"`
	TraceID   string         `json:"traceId"`
	Skill     string         `json:"skill"`
	State     TaskState      `json:"state"`
	CreatedAt time.Time      `json:"createdAt"`
	UpdatedAt time.Time      `json:"updatedAt"`
	Artifact  any            `json:"artifact,omitempty"`
	Error     string         `json:"error,omitempty"`
	History   []TaskEvent    `json:"history"`
	cancel    context.CancelFunc
}

// Server exposes `/.well-known/agent.json`, JSON-RPC 2.0 `/a2a` (`tasks/send`, `tasks/get`, `tasks/cancel`),
// SSE progress streaming `/a2a/tasks/{id}/events`, `/metrics` (Prometheus), and `/healthz`.
type Server struct {
	BaseURL string

	mu           sync.RWMutex
	tasks        map[string]*Task
	seq          atomic.Int64
	tasksTotal   atomic.Int64
	tasksActive  atomic.Int64
	tasksErrors  atomic.Int64
}

// NewServer creates a ready-to-serve A2A HTTP handler.
func NewServer(baseURL string) *Server {
	if baseURL == "" {
		baseURL = "http://localhost:8090"
	}
	return &Server{
		BaseURL: strings.TrimRight(baseURL, "/"),
		tasks:   make(map[string]*Task),
	}
}

// Handler returns the http.Handler implementing the complete A2A + metrics + healthz router.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/agent.json", s.handleAgentCard)
	mux.HandleFunc("/a2a", s.handleJSONRPC)
	mux.HandleFunc("/a2a/tasks/", s.handleTaskEvents)
	mux.HandleFunc("/metrics", s.handleMetrics)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok","service":"csql-data-a2a","version":"3.0.0"}`))
	})
	return mux
}

func (s *Server) handleAgentCard(w http.ResponseWriter, _ *http.Request) {
	card := map[string]any{
		"name":        "csql-data",
		"description": "Enterprise Cloud SQL Data Engine: Async Multi-TB Migration, Pre-Flight, Impact Simulation, PII Anonymization & Vector Benchmarking",
		"url":         s.BaseURL + "/a2a",
		"version":     "3.0.0",
		"capabilities": map[string]any{
			"streaming":              true,
			"pushNotifications":      false,
			"stateTransitionHistory": true,
		},
		"skills": []map[string]any{
			{"id": "impact_sim", "name": "Cloud SQL WAL/PITR Impact Simulator", "description": "Simulate disk bloat, WAL MB/s, XID wraparound & Immutable Vault cost."},
			{"id": "preflight", "name": "Migration Pre-Flight Doctor", "description": "Audit DDL or live DBs for DMS/PostgreSQL blockers + Fix-It SQL."},
			{"id": "convert_ddl", "name": "Cross-Engine DDL Converter", "description": "Convert MySQL/SQL Server/Oracle DDL -> Postgres/AlloyDB/Spanner-PG."},
			{"id": "vector_benchmark", "name": "pgvector/ScaNN Recall Benchmark", "description": "Benchmark clustered embedding Recall@K, p99 latency & CONCURRENTLY DDL."},
			{"id": "scan_app", "name": "App SQL Dialect Scanner", "description": "Scan app repos for MySQL/T-SQL/Oracle SQL idioms + PG rewrite diffs."},
		},
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(card)
}

func (s *Server) handleJSONRPC(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      any             `json:"id"`
		Method  string          `json:"method"`
		Params  json.RawMessage `json:"params"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeRPC(w, nil, nil, -32700, "invalid JSON: "+err.Error())
		return
	}

	switch req.Method {
	case "tasks/send":
		var p struct {
			ID     string         `json:"id"`
			Skill  string         `json:"skill"`
			Input  map[string]any `json:"input"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil {
			writeRPC(w, req.ID, nil, -32602, "invalid params: "+err.Error())
			return
		}
		if p.Skill == "" {
			writeRPC(w, req.ID, nil, -32602, "params.skill is required")
			return
		}
		t := s.submitTask(p.ID, p.Skill, p.Input)
		writeRPC(w, req.ID, t, 0, "")

	case "tasks/get":
		var p struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil || p.ID == "" {
			writeRPC(w, req.ID, nil, -32602, "params.id is required")
			return
		}
		s.mu.RLock()
		t, ok := s.tasks[p.ID]
		var copyTask Task
		if ok {
			copyTask = cloneTask(t)
		}
		s.mu.RUnlock()
		if !ok {
			writeRPC(w, req.ID, nil, -32001, "task not found: "+p.ID)
			return
		}
		writeRPC(w, req.ID, copyTask, 0, "")

	case "tasks/cancel":
		var p struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil || p.ID == "" {
			writeRPC(w, req.ID, nil, -32602, "params.id is required")
			return
		}
		s.mu.Lock()
		t, ok := s.tasks[p.ID]
		if ok && t.State != StateCompleted && t.State != StateFailed {
			if t.cancel != nil {
				t.cancel()
			}
			t.State = StateCanceled
			t.UpdatedAt = time.Now().UTC()
			t.History = append(t.History, TaskEvent{Timestamp: t.UpdatedAt, State: StateCanceled, Message: "Task canceled by caller"})
		}
		var copyTask Task
		if ok {
			copyTask = cloneTask(t)
		}
		s.mu.Unlock()
		if !ok {
			writeRPC(w, req.ID, nil, -32001, "task not found: "+p.ID)
			return
		}
		writeRPC(w, req.ID, copyTask, 0, "")

	default:
		writeRPC(w, req.ID, nil, -32601, "unknown A2A method: "+req.Method)
	}
}

func (s *Server) submitTask(reqID, skill string, input map[string]any) Task {
	id := strings.TrimSpace(reqID)
	if id == "" {
		id = fmt.Sprintf("task-%d-%d", time.Now().UTC().UnixNano(), s.seq.Add(1))
	}
	now := time.Now().UTC()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	t := &Task{
		ID:        id,
		TraceID:   fmt.Sprintf("csql-trace-%d", now.UnixNano()),
		Skill:     skill,
		State:     StateSubmitted,
		CreatedAt: now,
		UpdatedAt: now,
		History:   []TaskEvent{{Timestamp: now, State: StateSubmitted, Message: "Accepted async task for skill " + skill}},
		cancel:    cancel,
	}

	s.mu.Lock()
	s.tasks[id] = t
	snapshot := cloneTask(t)
	s.mu.Unlock()

	s.tasksTotal.Add(1)
	s.tasksActive.Add(1)

	go s.executeTask(ctx, t, input)
	return snapshot
}

func (s *Server) executeTask(ctx context.Context, t *Task, input map[string]any) {
	defer s.tasksActive.Add(-1)

	s.mu.Lock()
	if t.State == StateCanceled {
		s.mu.Unlock()
		return
	}
	t.State = StateWorking
	t.UpdatedAt = time.Now().UTC()
	t.History = append(t.History, TaskEvent{Timestamp: t.UpdatedAt, State: StateWorking, Message: "Executing skill " + t.Skill})
	s.mu.Unlock()

	artifact, err := runSkill(ctx, t.Skill, input)

	s.mu.Lock()
	defer s.mu.Unlock()
	if t.State == StateCanceled {
		return
	}
	t.UpdatedAt = time.Now().UTC()
	if err != nil {
		s.tasksErrors.Add(1)
		t.State = StateFailed
		t.Error = err.Error()
		t.History = append(t.History, TaskEvent{Timestamp: t.UpdatedAt, State: StateFailed, Message: err.Error()})
		return
	}
	t.State = StateCompleted
	t.Artifact = artifact
	t.History = append(t.History, TaskEvent{Timestamp: t.UpdatedAt, State: StateCompleted, Message: "Completed successfully"})
}

func runSkill(ctx context.Context, skill string, args map[string]any) (any, error) {
	str := func(k string) string {
		if v, ok := args[k].(string); ok {
			return v
		}
		return ""
	}
	num := func(k string, def int) int {
		if v, ok := args[k].(float64); ok {
			return int(v)
		}
		return def
	}

	switch skill {
	case "impact_sim":
		return impact.Simulate(impact.Input{
			Rows:         int64(num("rows", 10_000_000)),
			AvgRowBytes:  num("avg_row_bytes", 256),
			IndexCount:   num("indexes", 3),
			BulkLoadMode: str("mode"),
		}), nil
	case "vector_benchmark":
		return vector.RunBenchmark(vector.Options{
			Dims:      num("dims", 128),
			Rows:      num("rows", 400),
			IndexType: str("index_type"),
		}), nil
	case "convert_ddl":
		eng, err := conn.ParseEngine(str("source_engine"))
		if err != nil {
			return nil, err
		}
		td, err := convert.ParseTargetDialect(str("target_dialect"))
		if err != nil {
			return nil, err
		}
		ds, err := catalog.ParseDDL(str("ddl"), eng)
		if err != nil {
			return nil, err
		}
		opts := convert.DefaultOptions()
		opts.TargetDialect = td
		return convert.ToPostgres(ds, opts), nil
	case "preflight":
		eng, err := conn.ParseEngine(str("source_engine"))
		if err != nil {
			eng = conn.EngineMySQL
		}
		ds, err := catalog.ParseDDL(str("ddl"), eng)
		if err != nil {
			return nil, err
		}
		return preflight.Run(ctx, preflight.Options{Engine: eng, Schema: &ds})
	case "scan_app":
		return appscan.ScanDir(str("dir"), true)
	default:
		return nil, fmt.Errorf("unsupported A2A skill %q", skill)
	}
}

func (s *Server) handleTaskEvents(w http.ResponseWriter, r *http.Request) {
	// Path: /a2a/tasks/{id}/events
	rest := strings.TrimPrefix(r.URL.Path, "/a2a/tasks/")
	parts := strings.Split(rest, "/")
	if len(parts) != 2 || parts[1] != "events" {
		http.NotFound(w, r)
		return
	}
	id := parts[0]

	s.mu.RLock()
	t, ok := s.tasks[id]
	var snap Task
	if ok {
		snap = cloneTask(t)
	}
	s.mu.RUnlock()
	if !ok {
		http.NotFound(w, r)
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	flusher, _ := w.(http.Flusher)

	for _, ev := range snap.History {
		b, _ := json.Marshal(ev)
		fmt.Fprintf(w, "event: state\ndata: %s\n\n", b)
	}
	b, _ := json.Marshal(snap)
	fmt.Fprintf(w, "event: snapshot\ndata: %s\n\n", b)
	if flusher != nil {
		flusher.Flush()
	}
}

func (s *Server) handleMetrics(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	fmt.Fprintf(w, "# HELP csql_data_a2a_tasks_total Total async A2A tasks submitted.\n# TYPE csql_data_a2a_tasks_total counter\ncsql_data_a2a_tasks_total %d\n", s.tasksTotal.Load())
	fmt.Fprintf(w, "# HELP csql_data_a2a_tasks_active Currently executing async A2A tasks.\n# TYPE csql_data_a2a_tasks_active gauge\ncsql_data_a2a_tasks_active %d\n", s.tasksActive.Load())
	fmt.Fprintf(w, "# HELP csql_data_a2a_task_errors_total Total failed async A2A tasks.\n# TYPE csql_data_a2a_task_errors_total counter\ncsql_data_a2a_task_errors_total %d\n", s.tasksErrors.Load())
}

func cloneTask(t *Task) Task {
	c := *t
	c.cancel = nil
	c.History = append([]TaskEvent(nil), t.History...)
	return c
}

func writeRPC(w http.ResponseWriter, id any, result any, errCode int, errMsg string) {
	w.Header().Set("Content-Type", "application/json")
	resp := map[string]any{"jsonrpc": "2.0", "id": id}
	if errCode != 0 {
		resp["error"] = map[string]any{"code": errCode, "message": errMsg}
	} else {
		resp["result"] = result
	}
	_ = json.NewEncoder(w).Encode(resp)
}
