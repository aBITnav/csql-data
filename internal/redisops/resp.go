package redisops

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Client is a pure-Go, zero-dependency RESP2/RESP3 Redis/Valkey client supporting
// GCP Memorystore, AWS ElastiCache, Azure Cache for Redis (`redis://` and `rediss://`).
type Client struct {
	mu   sync.Mutex
	conn net.Conn
	r    *bufio.Reader
	w    *bufio.Writer
}

// Value models a decoded RESP reply.
type Value struct {
	Kind  byte // '+', '-', ':', '$', '*'
	Str   string
	Int   int64
	Null  bool
	Array []Value
}

// Dial parses `redis://[user:pass@]host:port[/db]` or `rediss://...` (TLS) and connects cleanly.
func Dial(ctx context.Context, rawURI string) (*Client, error) {
	u, err := url.Parse(strings.TrimSpace(rawURI))
	if err != nil {
		return nil, fmt.Errorf("invalid redis URI: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "redis" && scheme != "rediss" && scheme != "valkey" && scheme != "valkeys" {
		return nil, fmt.Errorf("unsupported redis scheme %q (use redis:// or rediss://)", u.Scheme)
	}
	host := u.Host
	if !strings.Contains(host, ":") {
		host += ":6379"
	}

	dialer := &net.Dialer{Timeout: 10 * time.Second}
	var c net.Conn
	if scheme == "rediss" || scheme == "valkeys" {
		tlsCfg := &tls.Config{ServerName: u.Hostname(), MinVersion: tls.VersionTLS12}
		c, err = tls.DialWithDialer(dialer, "tcp", host, tlsCfg)
	} else {
		c, err = dialer.DialContext(ctx, "tcp", host)
	}
	if err != nil {
		return nil, fmt.Errorf("connecting to redis %s: %w", host, err)
	}

	cl := &Client{
		conn: c,
		r:    bufio.NewReaderSize(c, 64*1024),
		w:    bufio.NewWriterSize(c, 64*1024),
	}

	// Authenticate if credentials are supplied
	if u.User != nil {
		pass, hasPass := u.User.Password()
		user := u.User.Username()
		if hasPass && pass != "" {
			if user != "" && user != "default" {
				if _, err := cl.Do("AUTH", user, pass); err != nil {
					_ = cl.Close()
					return nil, fmt.Errorf("redis AUTH(user,pass): %w", err)
				}
			} else {
				if _, err := cl.Do("AUTH", pass); err != nil {
					_ = cl.Close()
					return nil, fmt.Errorf("redis AUTH: %w", err)
				}
			}
		}
	}

	// Select logical DB if path contains /N
	if dbStr := strings.TrimPrefix(u.Path, "/"); dbStr != "" {
		if _, err := strconv.Atoi(dbStr); err == nil && dbStr != "0" {
			if _, err := cl.Do("SELECT", dbStr); err != nil {
				_ = cl.Close()
				return nil, fmt.Errorf("redis SELECT %s: %w", dbStr, err)
			}
		}
	}

	if _, err := cl.Do("PING"); err != nil {
		_ = cl.Close()
		return nil, fmt.Errorf("redis PING failed: %w", err)
	}
	return cl, nil
}

// Close closes the underlying TCP/TLS connection.
func (c *Client) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn != nil {
		return c.conn.Close()
	}
	return nil
}

// Do encodes and sends a RESP array command and reads the parsed Value reply.
func (c *Client) Do(args ...string) (Value, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if err := writeRESPArray(c.w, args); err != nil {
		return Value{}, err
	}
	if err := c.w.Flush(); err != nil {
		return Value{}, err
	}
	v, err := readRESP(c.r)
	if err != nil {
		return Value{}, err
	}
	if v.Kind == '-' {
		return v, fmt.Errorf("redis error: %s", v.Str)
	}
	return v, nil
}

// ScanAll iterates through all keys matching `pattern` using non-blocking cursor SCAN.
func (c *Client) ScanAll(pattern string, maxKeys int) ([]string, error) {
	if pattern == "" {
		pattern = "*"
	}
	cursor := "0"
	var keys []string
	seen := make(map[string]bool)

	for {
		v, err := c.Do("SCAN", cursor, "MATCH", pattern, "COUNT", "200")
		if err != nil {
			return keys, err
		}
		if len(v.Array) < 2 {
			break
		}
		cursor = v.Array[0].Str
		for _, k := range v.Array[1].Array {
			if !seen[k.Str] {
				seen[k.Str] = true
				keys = append(keys, k.Str)
				if maxKeys > 0 && len(keys) >= maxKeys {
					return keys, nil
				}
			}
		}
		if cursor == "0" || cursor == "" {
			break
		}
	}
	return keys, nil
}

func writeRESPArray(w *bufio.Writer, args []string) error {
	if _, err := fmt.Fprintf(w, "*%d\r\n", len(args)); err != nil {
		return err
	}
	for _, a := range args {
		if _, err := fmt.Fprintf(w, "$%d\r\n%s\r\n", len(a), a); err != nil {
			return err
		}
	}
	return nil
}

func readRESP(r *bufio.Reader) (Value, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return Value{}, err
	}
	line = strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r")
	if len(line) == 0 {
		return Value{}, fmt.Errorf("empty RESP frame")
	}
	kind := line[0]
	rest := line[1:]

	switch kind {
	case '+', '-':
		return Value{Kind: kind, Str: rest}, nil
	case ':':
		n, err := strconv.ParseInt(rest, 10, 64)
		if err != nil {
			return Value{}, err
		}
		return Value{Kind: ':', Int: n}, nil
	case '$':
		n, err := strconv.Atoi(rest)
		if err != nil {
			return Value{}, err
		}
		if n < 0 {
			return Value{Kind: '$', Null: true}, nil
		}
		buf := make([]byte, n+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return Value{}, err
		}
		return Value{Kind: '$', Str: string(buf[:n])}, nil
	case '*':
		n, err := strconv.Atoi(rest)
		if err != nil {
			return Value{}, err
		}
		if n < 0 {
			return Value{Kind: '*', Null: true}, nil
		}
		arr := make([]Value, n)
		for i := 0; i < n; i++ {
			item, err := readRESP(r)
			if err != nil {
				return Value{}, err
			}
			arr[i] = item
		}
		return Value{Kind: '*', Array: arr}, nil
	default:
		return Value{}, fmt.Errorf("unexpected RESP prefix %q", kind)
	}
}
