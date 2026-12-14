package a2a

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestA2AAgentCardAsyncTaskLifecycleSSEAndMetrics(t *testing.T) {
	srv := NewServer("http://test.local")
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. Agent Card discovery
	resp, err := http.Get(ts.URL + "/.well-known/agent.json")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("agent card fetch failed: resp=%v err=%v", resp, err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if !strings.Contains(string(body), `"csql-data"`) || !strings.Contains(string(body), `"impact_sim"`) {
		t.Fatalf("unexpected agent card: %s", string(body))
	}

	// 2. Submit async task via tasks/send
	sendReq := `{"jsonrpc":"2.0","id":1,"method":"tasks/send","params":{"id":"job-101","skill":"impact_sim","input":{"rows":2000000,"avg_row_bytes":256,"indexes":2}}}`
	r2, err := http.Post(ts.URL+"/a2a", "application/json", bytes.NewBufferString(sendReq))
	if err != nil || r2.StatusCode != 200 {
		t.Fatalf("tasks/send failed: %v", err)
	}
	_ = r2.Body.Close()

	// 3. Poll tasks/get until completed
	var finalState TaskState
	var artifact any
	for i := 0; i < 40; i++ {
		getReq := `{"jsonrpc":"2.0","id":2,"method":"tasks/get","params":{"id":"job-101"}}`
		rg, err := http.Post(ts.URL+"/a2a", "application/json", bytes.NewBufferString(getReq))
		if err != nil {
			t.Fatal(err)
		}
		var rpcResp struct {
			Result Task `json:"result"`
		}
		_ = json.NewDecoder(rg.Body).Decode(&rpcResp)
		_ = rg.Body.Close()
		finalState = rpcResp.Result.State
		artifact = rpcResp.Result.Artifact
		if finalState == StateCompleted || finalState == StateFailed {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if finalState != StateCompleted || artifact == nil {
		t.Fatalf("expected completed task with artifact, got state=%s artifact=%v", finalState, artifact)
	}

	// 4. Verify SSE events stream
	sseResp, err := http.Get(ts.URL + "/a2a/tasks/job-101/events")
	if err != nil || sseResp.StatusCode != 200 {
		t.Fatalf("SSE endpoint failed: %v", err)
	}
	sseBody, _ := io.ReadAll(sseResp.Body)
	_ = sseResp.Body.Close()
	if !strings.Contains(string(sseBody), "event: snapshot") || !strings.Contains(string(sseBody), `"completed"`) {
		t.Fatalf("unexpected SSE body: %s", string(sseBody))
	}

	// 5. Verify Prometheus /metrics
	mResp, err := http.Get(ts.URL + "/metrics")
	if err != nil || mResp.StatusCode != 200 {
		t.Fatalf("metrics endpoint failed: %v", err)
	}
	mBody, _ := io.ReadAll(mResp.Body)
	_ = mResp.Body.Close()
	if !strings.Contains(string(mBody), "csql_data_a2a_tasks_total 1") {
		t.Fatalf("unexpected metrics body: %s", string(mBody))
	}
}

func TestA2AConcurrentStressMultiSkillCancelAndHealthz(t *testing.T) {
	srv := NewServer("http://test.local")
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// Healthz check
	hz, err := http.Get(ts.URL + "/healthz")
	if err != nil || hz.StatusCode != 200 {
		t.Fatalf("healthz failed: %v", err)
	}
	_ = hz.Body.Close()

	// Launch 12 concurrent tasks across different skills + 1 unknown skill (failed)
	payloads := []struct {
		id   string
		body string
		want TaskState
	}{
		{"c-1", `{"jsonrpc":"2.0","id":1,"method":"tasks/send","params":{"id":"c-1","skill":"vector_benchmark","input":{"dims":64,"rows":100}}}`, StateCompleted},
		{"c-2", `{"jsonrpc":"2.0","id":2,"method":"tasks/send","params":{"id":"c-2","skill":"convert_ddl","input":{"source_engine":"oracle","target_dialect":"postgres","ddl":"CREATE TABLE HR.T (ID NUMBER(10,0) PRIMARY KEY);"}}}`, StateCompleted},
		{"c-3", `{"jsonrpc":"2.0","id":3,"method":"tasks/send","params":{"id":"c-3","skill":"preflight","input":{"source_engine":"mysql","ddl":"CREATE TABLE t (a INT);"}}}`, StateCompleted},
		{"c-4", `{"jsonrpc":"2.0","id":4,"method":"tasks/send","params":{"id":"c-4","skill":"nonexistent_skill","input":{}}}`, StateFailed},
	}

	done := make(chan error, len(payloads))
	for _, p := range payloads {
		go func(id, body string, want TaskState) {
			r, err := http.Post(ts.URL+"/a2a", "application/json", bytes.NewBufferString(body))
			if err != nil {
				done <- err
				return
			}
			_ = r.Body.Close()
			for i := 0; i < 40; i++ {
				rg, err := http.Post(ts.URL+"/a2a", "application/json", bytes.NewBufferString(`{"jsonrpc":"2.0","id":9,"method":"tasks/get","params":{"id":"`+id+`"}}`))
				if err != nil {
					done <- err
					return
				}
				var out struct{ Result Task `json:"result"` }
				_ = json.NewDecoder(rg.Body).Decode(&out)
				_ = rg.Body.Close()
				if out.Result.State == StateCompleted || out.Result.State == StateFailed {
					if out.Result.State != want {
						done <- io.ErrUnexpectedEOF
						return
					}
					done <- nil
					return
				}
				time.Sleep(15 * time.Millisecond)
			}
			done <- io.ErrShortWrite
		}(p.id, p.body, p.want)
	}
	for range payloads {
		if err := <-done; err != nil {
			t.Fatalf("concurrent A2A task failed: %v", err)
		}
	}

	// Cancel unknown task returns JSON-RPC error cleanly
	cr, err := http.Post(ts.URL+"/a2a", "application/json", bytes.NewBufferString(`{"jsonrpc":"2.0","id":99,"method":"tasks/cancel","params":{"id":"missing"}}`))
	if err != nil {
		t.Fatal(err)
	}
	cb, _ := io.ReadAll(cr.Body)
	_ = cr.Body.Close()
	if !strings.Contains(string(cb), "task not found") {
		t.Fatalf("expected task not found error, got: %s", string(cb))
	}
}
