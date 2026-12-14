package transfer

import (
	"encoding/json"
	"os"
	"sync"
	"time"
)

// TableProgress records durable transfer state for a single table so failed jobs can `--resume`.
type TableProgress struct {
	Table       string    `json:"table"`
	RowsDone    int64     `json:"rowsDone"`
	Completed   bool      `json:"completed"`
	Checksum    string    `json:"checksum,omitempty"`
	UpdatedAt   time.Time `json:"updatedAt"`
}

// Checkpoint persists crash-safe progress across export, import, and live migration runs.
type Checkpoint struct {
	mu        sync.Mutex
	path      string
	JobType   string                   `json:"jobType"`
	StartedAt time.Time                `json:"startedAt"`
	Tables    map[string]TableProgress `json:"tables"`
}

// LoadOrInitCheckpoint loads an existing checkpoint file (when resume=true) or creates a fresh one.
func LoadOrInitCheckpoint(path, jobType string, resume bool) (*Checkpoint, error) {
	cp := &Checkpoint{
		path:      path,
		JobType:   jobType,
		StartedAt: time.Now().UTC(),
		Tables:    make(map[string]TableProgress),
	}
	if path == "" || !resume {
		return cp, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return cp, nil
		}
		return nil, err
	}
	if err := json.Unmarshal(raw, cp); err != nil {
		return nil, err
	}
	if cp.Tables == nil {
		cp.Tables = make(map[string]TableProgress)
	}
	cp.path = path
	return cp, nil
}

// IsCompleted returns true if a table was already finished in a previous checkpointed run.
func (c *Checkpoint) IsCompleted(table string) bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.Tables[table].Completed
}

// Update records table progress and atomically flushes the checkpoint file to disk.
func (c *Checkpoint) Update(table string, rowsDone int64, completed bool, checksum string) error {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.Tables[table] = TableProgress{
		Table:     table,
		RowsDone:  rowsDone,
		Completed: completed,
		Checksum:  checksum,
		UpdatedAt: time.Now().UTC(),
	}
	if c.path == "" {
		return nil
	}
	raw, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	tmp := c.path + ".tmp"
	if err := os.WriteFile(tmp, append(raw, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, c.path)
}
