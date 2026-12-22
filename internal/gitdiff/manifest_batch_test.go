package gitdiff

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestManifestBatchReadsByIDWithinLimits(t *testing.T) {
	dir, git, write := initTestRepo(t)
	git("config", "core.autocrlf", "false")
	const binary = "before\n\x00after\n"
	write("a [1]/package.json", binary)
	write("b/package.json", "")
	write("c/package.json", binary)
	write("d/package.json", strings.Repeat("x", maxDiffFileBytes+1))
	const fullBlobs = maxManifestBatchBytes / maxDiffFileBytes
	for i := 0; i < fullBlobs; i++ {
		write(fmt.Sprintf("large%d/package.json", i), strings.Repeat(fmt.Sprint(i), maxDiffFileBytes))
	}
	git("add", ".")
	git("commit", "-m", "manifest sizes")
	repo, err := OpenRepo(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer repo.Close()
	rx := newRepoExec(t.Context(), repo)
	_, _, queue, err := listTreeSpecialEntriesAtRef(rx, "HEAD", true)
	if err != nil || len(queue) != 4+fullBlobs {
		t.Fatalf("unexpected manifest list %v, %v", queue, err)
	}
	// Interleave an unavailable object and an empty blob.
	missing := manifestQueueItem{path: "missing/package.json", oid: strings.Repeat("f", len(queue[0].oid))}
	queue = append([]manifestQueueItem{queue[0], missing}, queue[1:]...)
	var batch manifestBatch
	for i, m := range queue {
		got, err := batch.read(rx, "HEAD", queue[i:])
		switch m.path {
		case "a [1]/package.json", "c/package.json":
			if err != nil || string(got) != binary {
				t.Fatalf("read %s = %q, %v", m.path, got, err)
			}
			// The binary blob leaves room for all but one full-sized blob.
			if len(batch.sizes) != len(queue)-1 || len(batch.data) != 1+fullBlobs {
				t.Fatalf("expected duplicate IDs coalesced and contents limited, checked %d, loaded %d", len(batch.sizes), len(batch.data))
			}
		case missing.path:
			if !errors.Is(err, ErrMissingGitObject) || !strings.Contains(err.Error(), "HEAD:"+m.path) {
				t.Fatalf("missing blob error = %v", err)
			}
		case "b/package.json":
			if err != nil || len(got) != 0 {
				t.Fatalf("empty blob = %q, %v", got, err)
			}
		case "d/package.json":
			if err == nil || !strings.Contains(err.Error(), fmt.Sprintf("blob size %d exceeds limit", maxDiffFileBytes+1)) {
				t.Fatalf("oversize error = %v", err)
			}
		default:
			if err != nil || len(got) != maxDiffFileBytes || got[0] != m.path[len("large")] {
				t.Fatalf("read %s = %d bytes, %v", m.path, len(got), err)
			}
		}
	}
	if len(batch.data) != 1 {
		t.Fatalf("previous contents retained after byte limit, %d entries", len(batch.data))
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := batch.read(newRepoExec(ctx, repo), "HEAD", queue[len(queue)-1:]); !errors.Is(err, context.Canceled) {
		t.Fatalf("cached read ignored cancellation: %v", err)
	}

	// A non-blob in the response invalidates the batch. Isolate the bad
	// entry without losing either readable neighbor or retrying that group.
	commit, err := rx.runGit("rev-parse", "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	bad := manifestQueueItem{path: "absent/package.json", oid: strings.TrimSpace(string(commit))}
	mixed := []manifestQueueItem{queue[0], bad, queue[2]}
	batch = manifestBatch{}
	if got, err := batch.read(rx, "HEAD", mixed); err != nil || string(got) != binary || !batch.individual[bad.oid] {
		t.Fatalf("failed to isolate invalid batch: %q, %v", got, err)
	}
	if _, err := batch.read(rx, "HEAD", mixed[1:]); !errors.Is(err, ErrFileNotFound) {
		t.Fatalf("absent path error = %v", err)
	}
	if got, err := batch.read(rx, "HEAD", mixed[2:]); err != nil || len(got) != 0 {
		t.Fatalf("empty blob after invalid entry = %q, %v", got, err)
	}
}

func TestManifestBatchRejectsInvalidRecords(t *testing.T) {
	oid := strings.Repeat("a", 40)
	for _, metadata := range []string{
		"120000 blob " + oid, "160000 commit " + oid, "100644 tree " + oid,
		"100644 blob HEAD:path", "100644 blob " + oid + "\n" + oid, "100644 blob " + strings.Repeat("z", 40),
	} {
		if got := regularBlobOID([]byte(metadata)); got != "" {
			t.Fatalf("accepted invalid blob metadata %q", metadata)
		}
	}
	for _, length := range []int{40, 64} {
		id := strings.Repeat("b", length)
		if regularBlobOID([]byte("100755 blob "+id)) != id {
			t.Fatalf("rejected executable blob %s", id)
		}
	}
	for _, response := range []string{
		"", oid + " blob 1", oid + " tree 1\nx\n", oid + " blob -1\n",
		strings.Repeat("b", 40) + " blob 1\nx\n", oid + " blob 2\nxy\n",
		oid + " blob 1\nx", oid + " blob 1\nxy", oid + " blob 1\nx\nextra",
	} {
		b := manifestBatch{sizes: map[string]int64{oid: 1}}
		if err := b.parse([]byte(response), []string{oid}, true); err == nil || b.data != nil {
			t.Fatalf("accepted invalid cat-file response %q", response)
		}
	}
}

func TestAnalyzeHookEditsAcrossManifestBatches(t *testing.T) {
	dir, git, write := initTestRepo(t)
	const hook = `{"scripts":{"postinstall":"node ./setup.js"}}`
	for _, prefix := range []string{"a", "z"} {
		write(prefix+"/package.json", hook)
		write(prefix+"/setup.js", "console.log(1)\n")
	}
	for i := 0; i < maxManifestBatchItems; i++ {
		write(fmt.Sprintf("packages/%03d/package.json", i), fmt.Sprintf(`{"name":"p%d"}`, i))
	}
	git("add", ".")
	git("commit", "-m", "packages")
	write("a/setup.js", "console.log(2)\n")
	write("z/setup.js", "console.log(3)\n")
	git("add", ".")
	git("commit", "-m", "script edits")
	write("z/package.json", "{}")

	res, err := Analyze(dir, ParsedRange{Base: "HEAD~1", Head: "HEAD"})
	if err != nil {
		t.Fatal(err)
	}
	defer res.Close()
	var targets []string
	for _, f := range res.NewFindings {
		if f.RuleID == "VLT008" && strings.HasPrefix(f.Fingerprint, "hook-target:") {
			targets = append(targets, f.File)
		} else {
			t.Fatalf("unexpected finding: %+v", f)
		}
	}
	if strings.Join(targets, ",") != "a/setup.js,z/setup.js" {
		t.Fatalf("hook targets = %v", targets)
	}
}
