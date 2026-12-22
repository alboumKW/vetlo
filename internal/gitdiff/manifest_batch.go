package gitdiff

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

type manifestQueueItem struct {
	path         string
	oid          string // Only regular blobs from the head tree have an ID.
	isYarnDotEnv bool
}

// Keep paths and revision expressions out of the line-oriented cat-file input.
func regularBlobOID(metadata []byte) string {
	fields := bytes.Fields(metadata)
	if len(fields) != 3 || (string(fields[0]) != "100644" && string(fields[0]) != "100755") || string(fields[1]) != "blob" {
		return ""
	}
	oid := string(fields[2])
	if len(oid) != 40 && len(oid) != 64 {
		return ""
	}
	if _, err := hex.DecodeString(oid); err != nil {
		return ""
	}
	return oid
}

const (
	maxManifestBatchItems = 256
	maxManifestBatchBytes = 4 * maxDiffFileBytes
	maxBatchHeaderBytes   = 96 // SHA-256 ID, type, decimal size and both newlines.
	missingBlobSize       = -1
)

// Check sizes before requesting contents so even a single oversized object
// never needs to be streamed through Git. Keep only one batch of contents.
type manifestBatch struct {
	sizes      map[string]int64
	data       map[string][]byte
	individual map[string]bool
}

func (b *manifestBatch) read(rx repoExec, ref string, remaining []manifestQueueItem) ([]byte, error) {
	m := remaining[0]
	if ref == "" || m.oid == "" || b.individual[m.oid] {
		return readFileAt(rx, ref, m.path, maxDiffFileBytes)
	}
	if err := rx.ctx.Err(); err != nil {
		return nil, fmt.Errorf("git command canceled before start: %w", err)
	}
	window := remaining[:min(len(remaining), maxManifestBatchItems)]
	if _, ok := b.sizes[m.oid]; !ok {
		*b = manifestBatch{}
		if err := b.load(rx, window, false); err != nil {
			return retryManifestRead(rx, ref, m, err)
		}
	}
	size := b.sizes[m.oid]
	if size > maxDiffFileBytes {
		return nil, fmt.Errorf("blob size %d exceeds limit of %d bytes", size, maxDiffFileBytes)
	}
	if size != missingBlobSize {
		if _, ok := b.data[m.oid]; !ok {
			b.data = nil
			if err := b.load(rx, window, true); err != nil {
				return retryManifestRead(rx, ref, m, err)
			}
		}
		if data := b.data[m.oid]; data != nil {
			return data, nil
		}
	}
	return nil, fmt.Errorf("%w: blob %s for %s:%s is unavailable locally (partial clone / promisor object)", ErrMissingGitObject, m.oid, ref, m.path)
}

// A failed batch must not hide readable neighbors of a corrupt object.
func retryManifestRead(rx repoExec, ref string, m manifestQueueItem, err error) ([]byte, error) {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return nil, err
	}
	return readFileAt(rx, ref, m.path, maxDiffFileBytes)
}

func (b *manifestBatch) load(rx repoExec, window []manifestQueueItem, contents bool) error {
	var ids []string
	var total int64
	seen := make(map[string]bool)
	for _, m := range window {
		if m.oid == "" || seen[m.oid] {
			continue
		}
		if contents {
			size, checked := b.sizes[m.oid]
			if !checked {
				break
			}
			if size == missingBlobSize || size > maxDiffFileBytes {
				continue
			}
			if total+size > maxManifestBatchBytes {
				break
			}
			total += size
		}
		seen[m.oid] = true
		ids = append(ids, m.oid)
	}
	mode := "--batch-check"
	if contents {
		mode = "--batch"
	}
	limit := total + maxBatchHeaderBytes*int64(len(ids))
	input := strings.NewReader(strings.Join(ids, "\n") + "\n")
	out, err := runGitInputInDirCtx(rx.ctx, rx.repoDir, input, limit, "cat-file", mode)
	if err == nil {
		err = b.parse(out, ids, contents)
	}
	if err != nil {
		// Avoid resubmitting the same failing group for each remaining path.
		b.individual = seen
	}
	return err
}

func (b *manifestBatch) parse(out []byte, ids []string, contents bool) error {
	sizes := make(map[string]int64, len(ids))
	data := make(map[string][]byte, len(ids))
	for _, oid := range ids {
		header, rest, ok := bytes.Cut(out, []byte{'\n'})
		if !ok || len(header) > maxBatchHeaderBytes {
			return fmt.Errorf("invalid git cat-file header")
		}
		out = rest
		if string(header) == oid+" missing" {
			sizes[oid] = missingBlobSize
			data[oid] = nil
			continue
		}
		value, ok := strings.CutPrefix(string(header), oid+" blob ")
		size, err := strconv.ParseInt(value, 10, 64)
		if !ok || err != nil || size < 0 {
			return fmt.Errorf("invalid git cat-file metadata for %s", oid)
		}
		sizes[oid] = size
		if contents {
			if size > maxDiffFileBytes || size != b.sizes[oid] || size >= int64(len(out)) || out[size] != '\n' {
				return fmt.Errorf("invalid git cat-file contents for %s", oid)
			}
			data[oid] = out[:size:size]
			out = out[size+1:]
		}
	}
	if len(out) != 0 {
		return fmt.Errorf("unexpected trailing git cat-file output")
	}
	if contents {
		b.data = data
	} else {
		b.sizes = sizes
	}
	return nil
}
