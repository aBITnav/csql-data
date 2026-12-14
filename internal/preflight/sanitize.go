package preflight

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/aBITnav/csql-data/internal/storage"
)

// SanitizeOptions configures streaming data sanitization to prevent PostgreSQL COPY / DMS failures.
type SanitizeOptions struct {
	StripNULBytes   bool          // remove \x00 NUL bytes from strings (fatal in PG UTF-8 COPY)
	FixInvalidUTF8  bool          // replace invalid UTF-8 byte sequences with U+FFFD
	FixZeroDates    bool          // map MySQL '0000-00-00' / '0000-00-00 00:00:00' -> nil (SQL NULL)
	MaxBlobBytes    int           // if >0 and OffloadStore != nil, offload oversized values to GCS/local store
	OffloadStore    storage.Store // optional GCS or local object store for >MaxBlobBytes blobs
	OffloadPrefix   string        // object prefix e.g. "offloaded-blobs"
}

// DefaultSanitizeOptions enables all production-safe PostgreSQL COPY sanitizers.
func DefaultSanitizeOptions() SanitizeOptions {
	return SanitizeOptions{
		StripNULBytes:  true,
		FixInvalidUTF8: true,
		FixZeroDates:   true,
		MaxBlobBytes:   30 * 1024 * 1024, // 30 MB GCP DMS row cap
		OffloadPrefix:  "offloaded-blobs",
	}
}

// SanitizeStats tracks anomalies automatically repaired during streaming transfer.
type SanitizeStats struct {
	NULBytesStripped int64 `json:"nulBytesStripped"`
	InvalidUTF8Fixed int64 `json:"invalidUtf8Fixed"`
	ZeroDatesNulled  int64 `json:"zeroDatesNulled"`
	BlobsOffloaded   int64 `json:"blobsOffloaded"`
}

// SanitizeValue cleans a single cell value according to SanitizeOptions, updating stats.
func SanitizeValue(ctx context.Context, table, col string, val any, opts SanitizeOptions, stats *SanitizeStats) (any, error) {
	if val == nil {
		return nil, nil
	}

	var s string
	var isBytes bool
	switch v := val.(type) {
	case string:
		s = v
	case []byte:
		isBytes = true
		if opts.MaxBlobBytes > 0 && len(v) > opts.MaxBlobBytes && opts.OffloadStore != nil {
			uri, err := offloadBlob(ctx, opts, table, col, v)
			if err != nil {
				return nil, err
			}
			if stats != nil {
				stats.BlobsOffloaded++
			}
			return uri, nil
		}
		s = string(v)
	default:
		return val, nil
	}

	if opts.MaxBlobBytes > 0 && len(s) > opts.MaxBlobBytes && opts.OffloadStore != nil {
		uri, err := offloadBlob(ctx, opts, table, col, []byte(s))
		if err != nil {
			return nil, err
		}
		if stats != nil {
			stats.BlobsOffloaded++
		}
		return uri, nil
	}

	if opts.FixZeroDates {
		trimmed := strings.TrimSpace(s)
		if trimmed == "0000-00-00" || trimmed == "0000-00-00 00:00:00" || strings.HasPrefix(trimmed, "0000-00-00 00:00:00.") {
			if stats != nil {
				stats.ZeroDatesNulled++
			}
			return nil, nil
		}
	}

	if opts.StripNULBytes && strings.ContainsRune(s, 0) {
		s = strings.ReplaceAll(s, "\x00", "")
		if stats != nil {
			stats.NULBytesStripped++
		}
	}

	if opts.FixInvalidUTF8 && !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "\uFFFD")
		if stats != nil {
			stats.InvalidUTF8Fixed++
		}
	}

	if isBytes {
		return []byte(s), nil
	}
	return s, nil
}

// SanitizeRow sanitizes every value in a row map in-place.
func SanitizeRow(ctx context.Context, table string, row map[string]any, opts SanitizeOptions, stats *SanitizeStats) error {
	for k, v := range row {
		clean, err := SanitizeValue(ctx, table, k, v, opts, stats)
		if err != nil {
			return err
		}
		row[k] = clean
	}
	return nil
}

func offloadBlob(ctx context.Context, opts SanitizeOptions, table, col string, payload []byte) (string, error) {
	sum := sha256.Sum256(payload)
	key := hex.EncodeToString(sum[:12])
	prefix := strings.Trim(opts.OffloadPrefix, "/")
	if prefix == "" {
		prefix = "offloaded-blobs"
	}
	rel := fmt.Sprintf("%s/%s/%s/%s.bin", prefix, table, col, key)
	if err := opts.OffloadStore.WriteBytes(ctx, rel, payload); err != nil {
		return "", fmt.Errorf("offloading oversized blob %s.%s (%d bytes): %w", table, col, len(payload), err)
	}
	return opts.OffloadStore.Location(rel), nil
}
