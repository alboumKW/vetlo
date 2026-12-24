package registry

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/bits"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/alboumKW/vetlo/internal/lockfile"
)

const (
	defaultGoIndexURL  = "https://index.golang.org/index"
	defaultGoSumDBURL  = "https://sum.golang.org/lookup"
	defaultGoSumDBKey  = "sum.golang.org+033de0ae+Ac4zctda0e5eza+HJyk9SxEdh+s3Ux18htTTAD8OuAn8"
	goSumCachePrefix   = "go:sumdb:v3:"
	goIndexCutoffLimit = 5
	maxGoIndexLines    = 50
	goSumTileHeight    = 8
	goSumTileWidth     = 1 << goSumTileHeight
	maxCachedGoTiles   = 4096
)

// builtInGoSumAnchor is a live-observed sum.golang.org tree head recorded on 2026-11-29.
// Used only when querying the default live sum.golang.org endpoint with the official key.
var builtInGoSumAnchor = GoSumCheckpoint{
	KeyID:      "sum.golang.org+033de0ae",
	ObservedAt: time.Date(2026, 11, 29, 19, 10, 0, 0, time.UTC),
	TreeSize:   72491706,
}

type goSumCutoff struct {
	Valid            bool // true iff a verified sum.golang.org checkpoint observed <= CutoffTime exists
	CutoffRec        int64
	CutoffTime       time.Time
	ObservedFresh    map[string]time.Time
	cachedCheckpoint GoSumCheckpoint
}

type goIndexEntry struct {
	Path      string `json:"Path"`
	Version   string `json:"Version"`
	Timestamp string `json:"Timestamp"`
}

type goSumVerifier struct {
	id      string
	name    string
	keyHash [4]byte
	pubKey  ed25519.PublicKey
}

type goSumLookupParsed struct {
	RecordID   int64
	RecordData []byte
	TreeSize   int64
	RootHash   [32]byte
}

func goSumCacheKey(verifierID, modPath, version string) string {
	return goSumCachePrefix + verifierID + "|" + modPath + "@" + version
}

func (c *Client) goSumDBKeyOrDefault() string {
	if c.GoSumDBKey != "" {
		return c.GoSumDBKey
	}
	return defaultGoSumDBKey
}

func (c *Client) goSumDBTileBaseURL() string {
	base := strings.TrimRight(strings.TrimSpace(c.GoSumDBURL), "/")
	base = strings.TrimSuffix(base, "/lookup")
	if base == "" {
		return ""
	}
	return fmt.Sprintf("%s/tile/%d", base, goSumTileHeight)
}

func (c *Client) goIndexUnmockedInTest() bool {
	return c.DepsDevURL != defaultDepsDevURL && c.GoIndexURL == defaultGoIndexURL
}

func (c *Client) goSumDBLookupUnmockedInTest() bool {
	return c.DepsDevURL != defaultDepsDevURL && c.GoSumDBURL == defaultGoSumDBURL
}

func (c *Client) goSumDBUnmockedInTest() bool {
	return c.DepsDevURL != defaultDepsDevURL && c.GoIndexURL == defaultGoIndexURL && c.GoSumDBURL == defaultGoSumDBURL
}

// isValidGoNoteName checks Go signed-note signer name rules (valid UTF-8, nonempty,
// printable graphic runes only, no Unicode whitespace, no '+').
func isValidGoNoteName(name string) bool {
	if name == "" || !utf8.ValidString(name) {
		return false
	}
	for _, r := range name {
		if unicode.IsSpace(r) || r == '+' || !unicode.IsGraphic(r) {
			return false
		}
	}
	return true
}

// parseGoSumDBVerifierKey parses a Go signed-note Ed25519 verifier key of the form
// "<name>+<8-hex-keyhash>+<base64(0x01 || 32-byte-ed25519-pubkey)>".
func parseGoSumDBVerifierKey(vkey string) (goSumVerifier, bool) {
	if !utf8.ValidString(vkey) {
		return goSumVerifier{}, false
	}
	parts := strings.SplitN(vkey, "+", 3)
	if len(parts) != 3 {
		return goSumVerifier{}, false
	}
	name, hexHash, b64Body := parts[0], parts[1], parts[2]
	if !isValidGoNoteName(name) || len(hexHash) != 8 || b64Body == "" || strings.IndexFunc(b64Body, unicode.IsSpace) >= 0 {
		return goSumVerifier{}, false
	}
	wantHash, err := hex.DecodeString(hexHash)
	if err != nil || len(wantHash) != 4 {
		return goSumVerifier{}, false
	}
	rawKey, err := base64.StdEncoding.DecodeString(b64Body)
	if err != nil || len(rawKey) != 1+ed25519.PublicKeySize || rawKey[0] != 1 {
		return goSumVerifier{}, false
	}
	h := sha256.New()
	_, _ = h.Write([]byte(name))
	_, _ = h.Write([]byte{'\n'})
	_, _ = h.Write(rawKey)
	calcHash := h.Sum(nil)
	if !bytes.Equal(calcHash[:4], wantHash) {
		return goSumVerifier{}, false
	}
	var kh [4]byte
	copy(kh[:], wantHash)
	return goSumVerifier{
		id:      name + "+" + strings.ToLower(hexHash),
		name:    name,
		keyHash: kh,
		pubKey:  ed25519.PublicKey(rawKey[1:]),
	}, true
}

func verifyGoSumNoteSignature(v goSumVerifier, signedMsg []byte, sigBlock string) bool {
	if len(v.pubKey) != ed25519.PublicKeySize || len(signedMsg) == 0 {
		return false
	}
	// Go signed notes require every signature line to end with LF.
	if !strings.HasSuffix(sigBlock, "\n") {
		return false
	}
	body := strings.TrimSuffix(sigBlock, "\n")
	if body == "" {
		return false
	}
	// Go signed notes prefix each signature line with U+2014 + space + verifier name + space.
	// Validate UTF-8, signer name rules, and Base64 decoding on EVERY signature line
	// (never skipping lines after one valid signature matches).
	sigLinePrefix := "\u2014 "
	verified := false
	for _, line := range strings.Split(body, "\n") {
		if !strings.HasPrefix(line, sigLinePrefix) {
			return false
		}
		rest := line[len(sigLinePrefix):]
		signerName, b64Sig, ok := strings.Cut(rest, " ")
		if !ok || !isValidGoNoteName(signerName) || b64Sig == "" || !utf8.ValidString(b64Sig) || strings.IndexFunc(b64Sig, unicode.IsSpace) >= 0 {
			return false
		}
		rawSig, err := base64.StdEncoding.DecodeString(b64Sig)
		if err != nil || len(rawSig) < 5 {
			return false
		}
		if verified || signerName != v.name {
			continue
		}
		if len(rawSig) != 4+ed25519.SignatureSize || !bytes.Equal(rawSig[:4], v.keyHash[:]) {
			continue
		}
		if ed25519.Verify(v.pubKey, signedMsg, rawSig[4:]) {
			verified = true
		}
	}
	return verified
}

func isStrictASCIIDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// resolveGoSumCutoff builds Go cooldown evidence from:
//  1. Observed, verifier-scoped sum.golang.org tree-head checkpoints in PublishCache
//     (plus the live built-in anchor when using the default endpoint and official key):
//     a checkpoint with ObservedAt <= cutoffTime proves every record < TreeSize existed
//     by cutoffTime. Checkpoints observed after cutoffTime are never used to classify
//     records as newly recorded, because /lookup may return an older historical tree head.
//  2. index.golang.org entries with Timestamp >= cutoffTime strictly as positive freshness
//     evidence (never used to clear a module, because index timestamps reflect proxy caching
//     and checksum records can be added on demand).
func (c *Client) resolveGoSumCutoff(ctx context.Context, minAge time.Duration, now time.Time) goSumCutoff {
	cutoffTime := now.UTC().Add(-minAge)
	res := goSumCutoff{
		CutoffTime: cutoffTime,
	}

	if verifier, ok := parseGoSumDBVerifierKey(c.goSumDBKeyOrDefault()); ok {
		res.cachedCheckpoint = c.Cache.goSumCheckpointAt(verifier.id, cutoffTime)
		res.CutoffRec = res.cachedCheckpoint.TreeSize
		if c.GoSumDBURL == defaultGoSumDBURL && c.goSumDBKeyOrDefault() == defaultGoSumDBKey && !c.goSumDBLookupUnmockedInTest() {
			if !builtInGoSumAnchor.ObservedAt.IsZero() && !builtInGoSumAnchor.ObservedAt.After(cutoffTime) {
				res.CutoffRec = max(res.CutoffRec, builtInGoSumAnchor.TreeSize)
			}
		}
		res.Valid = res.CutoffRec > 0
	}

	if ctx.Err() != nil || c.goSumDBUnmockedInTest() || c.goIndexUnmockedInTest() {
		return res
	}
	indexBase := strings.TrimSpace(c.GoIndexURL)
	if indexBase == "" {
		return res
	}
	u, err := url.Parse(indexBase)
	if err != nil {
		return res
	}
	q := u.Query()
	q.Set("since", cutoffTime.Format(time.RFC3339Nano))
	q.Set("limit", strconv.Itoa(goIndexCutoffLimit))
	u.RawQuery = q.Encode()

	raw, ok := c.getText(ctx, u.String(), 256*1024)
	if !ok {
		return res
	}

	observedFresh := make(map[string]time.Time, goIndexCutoffLimit)
	lines := strings.Split(raw, "\n")
	if len(lines) > maxGoIndexLines {
		lines = lines[:maxGoIndexLines]
	}
	seen := 0
	for _, line := range lines {
		if seen >= goIndexCutoffLimit {
			break
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		var e goIndexEntry
		if json.Unmarshal([]byte(trimmed), &e) != nil {
			continue
		}
		e.Path = strings.TrimSpace(e.Path)
		e.Version = strings.TrimSpace(e.Version)
		if e.Path == "" || e.Version == "" {
			continue
		}
		if hasUnsafeNameOrVersionChars(e.Path, false) || hasUnsafeNameOrVersionChars(e.Version, false) {
			continue
		}
		if strings.HasPrefix(e.Path, "/") || strings.ContainsAny(e.Path, "\\\x00\r\n") || strings.ContainsAny(e.Version, "/\\\x00\r\n") {
			continue
		}
		badSeg := false
		for _, seg := range strings.Split(e.Path, "/") {
			if seg == "" || seg == "." || seg == ".." {
				badSeg = true
				break
			}
		}
		if badSeg {
			continue
		}
		ts, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(e.Timestamp))
		if err != nil || ts.IsZero() || ts.UTC().Before(cutoffTime) {
			continue
		}
		observedFresh[e.Path+"@"+e.Version] = ts.UTC()
		seen++
	}
	if len(observedFresh) > 0 {
		res.ObservedFresh = observedFresh
	}
	return res
}

func parseGoSumLookupResponse(raw, wantMod, wantVer string, v goSumVerifier) (goSumLookupParsed, bool) {
	if !utf8.ValidString(raw) || strings.ContainsRune(raw, '\r') {
		return goSumLookupParsed{}, false
	}
	part1, rest, ok := strings.Cut(raw, "\n\n")
	if !ok {
		return goSumLookupParsed{}, false
	}
	recLine, recBody, ok := strings.Cut(part1, "\n")
	if !ok || !isStrictASCIIDigits(recLine) {
		return goSumLookupParsed{}, false
	}
	rec, err := strconv.ParseInt(recLine, 10, 64)
	if err != nil || rec < 0 {
		return goSumLookupParsed{}, false
	}
	firstRecLine, _, _ := strings.Cut(recBody, "\n")
	prefix := wantMod + " " + wantVer + " h1:"
	if !strings.HasPrefix(firstRecLine, prefix) || len(strings.TrimSpace(firstRecLine[len(prefix):])) == 0 {
		return goSumLookupParsed{}, false
	}

	noteBody, sigBlock, ok := strings.Cut(rest, "\n\n")
	if !ok {
		return goSumLookupParsed{}, false
	}
	noteLines := strings.Split(noteBody, "\n")
	if len(noteLines) != 3 || noteLines[0] != "go.sum database tree" {
		return goSumLookupParsed{}, false
	}
	if !isStrictASCIIDigits(noteLines[1]) {
		return goSumLookupParsed{}, false
	}
	treeSize, err := strconv.ParseInt(noteLines[1], 10, 64)
	if err != nil || treeSize <= rec || treeSize > (int64(1)<<60) {
		return goSumLookupParsed{}, false
	}
	rootRaw, err := base64.StdEncoding.DecodeString(noteLines[2])
	if err != nil || len(rootRaw) != sha256.Size {
		return goSumLookupParsed{}, false
	}
	signedMsg := []byte(noteBody + "\n")
	if !verifyGoSumNoteSignature(v, signedMsg, sigBlock) {
		return goSumLookupParsed{}, false
	}
	var rootHash [32]byte
	copy(rootHash[:], rootRaw)
	return goSumLookupParsed{
		RecordID:   rec,
		RecordData: []byte(recBody + "\n"),
		TreeSize:   treeSize,
		RootHash:   rootHash,
	}, true
}

func goSumRecordHash(data []byte) [32]byte {
	h := sha256.New()
	_, _ = h.Write([]byte{0x00})
	_, _ = h.Write(data)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func goSumNodeHash(left, right [32]byte) [32]byte {
	var buf [1 + 32 + 32]byte
	buf[0] = 0x01
	copy(buf[1:33], left[:])
	copy(buf[33:65], right[:])
	return sha256.Sum256(buf[:])
}

func encodeGoSumTileIndex(n int64) string {
	if n == 0 {
		return "000"
	}
	var chunks []string
	for n > 0 {
		chunks = append(chunks, fmt.Sprintf("%03d", n%1000))
		n /= 1000
	}
	for i, j := 0, len(chunks)-1; i < j; i, j = i+1, j-1 {
		chunks[i], chunks[j] = chunks[j], chunks[i]
	}
	for i := 0; i < len(chunks)-1; i++ {
		chunks[i] = "x" + chunks[i]
	}
	return strings.Join(chunks, "/")
}

type stagedGoSumTile struct {
	level    int
	tileN    int64
	cacheKey string
	hashes   [][32]byte
}

func (c *Client) fetchGoSumTile(ctx context.Context, verifierID, tileBase string, level int, tileN int64, width int, local map[string][][32]byte, pendingFull map[string]stagedGoSumTile) ([][32]byte, bool) {
	if width < 1 || width > goSumTileWidth || level < 0 || tileN < 0 {
		return nil, false
	}
	fullURL := fmt.Sprintf("%s/%d/%s", tileBase, level, encodeGoSumTileIndex(tileN))
	fullCacheKey := verifierID + "|" + fullURL

	// Reuse a verified cached full tile for both full and partial requests (an append-only
	// full tile's prefix equals any partial tile at the same level and index).
	if cached, ok := local[fullURL]; ok && len(cached) >= width {
		return cached[:width], true
	}
	c.goSumTileMu.Lock()
	cachedFull, hasFull := c.goSumTiles[fullCacheKey]
	c.goSumTileMu.Unlock()
	if hasFull && len(cachedFull) >= width {
		local[fullURL] = cachedFull
		return cachedFull[:width], true
	}

	parseHashes := func(raw []byte, count int) ([][32]byte, bool) {
		if len(raw) != count*sha256.Size {
			return nil, false
		}
		hashes := make([][32]byte, count)
		for i := 0; i < count; i++ {
			copy(hashes[i][:], raw[i*sha256.Size:(i+1)*sha256.Size])
		}
		return hashes, true
	}

	if width < goSumTileWidth {
		partialURL := fmt.Sprintf("%s.p/%d", fullURL, width)
		if cached, ok := local[partialURL]; ok {
			return cached, true
		}
		if raw, ok := c.getBytes(ctx, partialURL, int64(width*sha256.Size)); ok {
			if hashes, ok := parseHashes(raw, width); ok {
				local[partialURL] = hashes
				return hashes, true
			}
		}
		// Per Go sumdb protocol, a server whose tile has since become full may return
		// 404 for .p/W; fall back to fetching the full tile and slicing its first W hashes.
		// Never promote fullHashes into the shared cache here because the signed root of
		// this partial tree does not authenticate hashes beyond index width-1.
		rawFull, ok := c.getBytes(ctx, fullURL, int64(goSumTileWidth*sha256.Size))
		if !ok {
			return nil, false
		}
		fullHashes, ok := parseHashes(rawFull, goSumTileWidth)
		if !ok {
			return nil, false
		}
		prefix := append([][32]byte(nil), fullHashes[:width]...)
		local[partialURL] = prefix
		return prefix, true
	}

	raw, ok := c.getBytes(ctx, fullURL, int64(goSumTileWidth*sha256.Size))
	if !ok {
		return nil, false
	}
	hashes, ok := parseHashes(raw, goSumTileWidth)
	if !ok {
		return nil, false
	}
	local[fullURL] = hashes
	pendingFull[fullCacheKey] = stagedGoSumTile{
		level:    level,
		tileN:    tileN,
		cacheKey: fullCacheKey,
		hashes:   hashes,
	}
	return hashes, true
}

// verifyGoSumRecordInclusion proves that parsed.RecordData is stored at leaf index
// parsed.RecordID inside the signed Merkle tree (parsed.TreeSize, parsed.RootHash)
// by fetching the minimal RFC 6962 / Go tlog tiles from /tile/8/...
func (c *Client) verifyGoSumRecordInclusion(ctx context.Context, verifierID string, parsed goSumLookupParsed) bool {
	tileBase := c.goSumDBTileBaseURL()
	if tileBase == "" || parsed.RecordID < 0 || parsed.TreeSize <= parsed.RecordID {
		return false
	}
	localTiles := make(map[string][][32]byte, 8)
	pendingFull := make(map[string]stagedGoSumTile, 8)
	storedHash := func(level int, index int64) ([32]byte, bool) {
		L := level / goSumTileHeight
		r := level % goSumTileHeight
		levelNodes := parsed.TreeSize >> (goSumTileHeight * L)
		baseIdx := index << r
		tileN := baseIdx >> goSumTileHeight
		baseStart := int(baseIdx & (goSumTileWidth - 1))
		span := 1 << r
		rem := levelNodes - tileN*goSumTileWidth
		if rem <= 0 {
			return [32]byte{}, false
		}
		width := goSumTileWidth
		if rem < goSumTileWidth {
			width = int(rem)
		}
		if baseStart+span > width {
			return [32]byte{}, false
		}
		tile, ok := c.fetchGoSumTile(ctx, verifierID, tileBase, L, tileN, width, localTiles, pendingFull)
		if !ok {
			return [32]byte{}, false
		}
		cur := make([][32]byte, span)
		copy(cur, tile[baseStart:baseStart+span])
		for len(cur) > 1 {
			next := make([][32]byte, len(cur)/2)
			for i := 0; i < len(next); i++ {
				next[i] = goSumNodeHash(cur[2*i], cur[2*i+1])
			}
			cur = next
		}
		return cur[0], true
	}

	type subtree struct {
		level int
		index int64
		lo    int64
		hi    int64
	}
	var subtrees []subtree
	var offset int64
	for l := bits.Len64(uint64(parsed.TreeSize)) - 1; l >= 0; l-- {
		size := int64(1) << l
		if parsed.TreeSize&size != 0 {
			subtrees = append(subtrees, subtree{
				level: l,
				index: offset >> l,
				lo:    offset,
				hi:    offset + size,
			})
			offset += size
		}
	}
	if len(subtrees) == 0 {
		return false
	}

	type climbedEntry struct {
		tileN int64
		pos   int
		hash  [32]byte
	}
	climbedAtTileBase := make(map[int]climbedEntry, 4)

	subtreeHashes := make([][32]byte, len(subtrees))
	foundRec := false
	for i, st := range subtrees {
		if st.lo <= parsed.RecordID && parsed.RecordID < st.hi {
			foundRec = true
			h := goSumRecordHash(parsed.RecordData)
			idx := parsed.RecordID
			for curL := 0; curL < st.level; curL++ {
				if curL%goSumTileHeight == 0 {
					climbedAtTileBase[curL/goSumTileHeight] = climbedEntry{
						tileN: idx >> goSumTileHeight,
						pos:   int(idx & (goSumTileWidth - 1)),
						hash:  h,
					}
				}
				sib, ok := storedHash(curL, idx^1)
				if !ok {
					return false
				}
				if idx&1 == 0 {
					h = goSumNodeHash(h, sib)
				} else {
					h = goSumNodeHash(sib, h)
				}
				idx >>= 1
			}
			if st.level%goSumTileHeight == 0 {
				climbedAtTileBase[st.level/goSumTileHeight] = climbedEntry{
					tileN: idx >> goSumTileHeight,
					pos:   int(idx & (goSumTileWidth - 1)),
					hash:  h,
				}
			}
			subtreeHashes[i] = h
		} else {
			sh, ok := storedHash(st.level, st.index)
			if !ok {
				return false
			}
			subtreeHashes[i] = sh
		}
	}
	if !foundRec {
		return false
	}

	acc := subtreeHashes[len(subtreeHashes)-1]
	for i := len(subtreeHashes) - 2; i >= 0; i-- {
		acc = goSumNodeHash(subtreeHashes[i], acc)
	}
	if acc != parsed.RootHash {
		return false
	}
	if len(pendingFull) > 0 {
		c.goSumTileMu.Lock()
		if c.goSumTiles == nil {
			c.goSumTiles = make(map[string][][32]byte)
		}
		for k, st := range pendingFull {
			// Verify the single leaf slot skipped along the climbed path before caching
			// so all 256 hashes of every cached full tile are authenticated by RootHash.
			if ce, ok := climbedAtTileBase[st.level]; ok && ce.tileN == st.tileN {
				if ce.pos < 0 || ce.pos >= len(st.hashes) || st.hashes[ce.pos] != ce.hash {
					continue
				}
			}
			if len(c.goSumTiles) >= maxCachedGoTiles {
				break
			}
			c.goSumTiles[k] = st.hashes
		}
		c.goSumTileMu.Unlock()
	}
	return true
}

func (c *Client) fetchGoSumRecordFromServer(ctx context.Context, verifier goSumVerifier, modPath, version string) (int64, bool) {
	if ctx.Err() != nil || c.goSumDBLookupUnmockedInTest() {
		return 0, false
	}
	base := strings.TrimRight(strings.TrimSpace(c.GoSumDBURL), "/")
	if base == "" || modPath == "" || version == "" {
		return 0, false
	}
	escapedMod := escapeGoProxyModulePath(modPath)
	escapedVer := url.PathEscape(escapeGoModulePath(version))
	u := fmt.Sprintf("%s/%s@%s", base, escapedMod, escapedVer)
	raw, ok := c.getText(ctx, u, 64*1024)
	if !ok {
		return 0, false
	}
	parsed, ok := parseGoSumLookupResponse(raw, modPath, version, verifier)
	if !ok {
		return 0, false
	}
	if !c.verifyGoSumRecordInclusion(ctx, verifier.id, parsed) {
		return 0, false
	}
	// Measure observation time AFTER the signed tree head is received and verified so a
	// slow response can never be backdated to scan start and clear records against a cutoff
	// inside the request window.
	observedAt := c.now()
	if parsed.TreeSize > 0 && !observedAt.IsZero() {
		c.Cache.RecordGoSumCheckpoint(verifier.id, observedAt, parsed.TreeSize)
	}
	return parsed.RecordID, true
}

func (c *Client) lookupGoSumRecord(ctx context.Context, modPath, version string) (int64, bool) {
	verifier, ok := parseGoSumDBVerifierKey(c.goSumDBKeyOrDefault())
	if !ok {
		return 0, false
	}
	key := goSumCacheKey(verifier.id, modPath, version)
	if rec, ok := c.Cache.GetGoSumRecord(key); ok {
		return rec, true
	}
	rec, ok := c.fetchGoSumRecordFromServer(ctx, verifier, modPath, version)
	if !ok {
		return 0, false
	}
	c.Cache.SetGoSumRecord(key, rec)
	return rec, true
}

func (c *Client) verifyGoModulesWithSumDB(ctx context.Context, goPkgs []lockfile.Package, minAge time.Duration, now time.Time, out map[string]publishTimeInfo) goSumCutoff {
	if len(goPkgs) == 0 {
		return goSumCutoff{}
	}
	cutoff := c.resolveGoSumCutoff(ctx, minAge, now)
	remaining := make([]lockfile.Package, 0, len(goPkgs))
	for _, p := range goPkgs {
		if obsTS, observed := cutoff.ObservedFresh[p.Name+"@"+p.Version]; observed && !cutoff.Valid {
			out[c.publishLookupKey(p)] = publishTimeInfo{
				PublishedAt:    obsTS,
				Found:          true,
				WithinCooldown: true,
			}
			continue
		}
		remaining = append(remaining, p)
	}
	if len(remaining) == 0 {
		return cutoff
	}

	sem := make(chan struct{}, maxFallbackWorkers)
	var mu sync.Mutex
	var verified bool
	var wg sync.WaitGroup

loop:
	for _, pkg := range remaining {
		if ctx.Err() != nil {
			break
		}
		select {
		case <-ctx.Done():
			break loop
		case sem <- struct{}{}:
		}
		wg.Add(1)
		go func(p lockfile.Package) {
			defer wg.Done()
			defer func() { <-sem }()
			key := c.publishLookupKey(p)
			obsTS, observedFresh := cutoff.ObservedFresh[p.Name+"@"+p.Version]
			rec, ok := c.lookupGoSumRecord(ctx, p.Name, p.Version)
			var info publishTimeInfo
			switch {
			case ok && cutoff.Valid && rec < cutoff.CutoffRec:
				// Pre-cutoff membership is permanent in an append-only log and clears
				// cooldown regardless of proxy caching time or historical lookup trees.
				info = publishTimeInfo{
					Found:           true,
					VerifiedByGoSum: true,
					WithinCooldown:  false,
					GoSumRecord:     rec,
					GoSumCutoff:     cutoff.CutoffRec,
				}
			case observedFresh:
				info = publishTimeInfo{
					PublishedAt:    obsTS,
					Found:          true,
					WithinCooldown: true,
				}
			case !ok:
				info = publishTimeInfo{
					UnverifiedCause: "could not verify Go module first-seen record in sum.golang.org",
				}
			default:
				info = publishTimeInfo{
					UnverifiedCause: "Go module age cannot be verified without a sum.golang.org checkpoint observed at or before cooldown cutoff",
				}
			}
			mu.Lock()
			verified = verified || info.VerifiedByGoSum
			out[key] = info
			mu.Unlock()
		}(pkg)
	}
	wg.Wait()
	// A large batch can compact away the selected tree before a newly
	// verified record enters the cache. Restore that actual observation
	// if needed. Never persist the endpoint-specific built-in anchor.
	cp := cutoff.cachedCheckpoint
	if verified && cp.TreeSize == cutoff.CutoffRec && c.Cache.goSumCheckpointAt(cp.KeyID, cp.ObservedAt).TreeSize < cp.TreeSize {
		c.Cache.RecordGoSumCheckpoint(cp.KeyID, cp.ObservedAt, cp.TreeSize)
	}
	return cutoff
}

func escapeGoModulePath(mod string) string {
	var b strings.Builder
	b.Grow(len(mod))
	for _, r := range mod {
		if r >= 'A' && r <= 'Z' {
			b.WriteByte('!')
			b.WriteRune(r + ('a' - 'A'))
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func escapeGoProxyModulePath(mod string) string {
	encoded := escapeGoModulePath(mod)
	segs := strings.Split(encoded, "/")
	for i, seg := range segs {
		segs[i] = url.PathEscape(seg)
	}
	return strings.Join(segs, "/")
}

type parsedGoSemver struct {
	valid      bool
	major      int
	minor      int
	patch      int
	prerelease string
}

func parseGoSemver(v string) parsedGoSemver {
	s := strings.TrimPrefix(v, "v")
	if plus := strings.IndexByte(s, '+'); plus >= 0 {
		s = s[:plus]
	}
	pre := ""
	if dash := strings.IndexByte(s, '-'); dash >= 0 {
		pre = s[dash+1:]
		s = s[:dash]
	}
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return parsedGoSemver{}
	}
	maj, err1 := strconv.Atoi(parts[0])
	min, err2 := strconv.Atoi(parts[1])
	pat, err3 := strconv.Atoi(parts[2])
	if err1 != nil || err2 != nil || err3 != nil || maj < 0 || min < 0 || pat < 0 {
		return parsedGoSemver{}
	}
	return parsedGoSemver{
		valid:      true,
		major:      maj,
		minor:      min,
		patch:      pat,
		prerelease: pre,
	}
}

func compareGoVersionLess(a, b string) bool {
	pa, pb := parseGoSemver(a), parseGoSemver(b)
	if pa.valid != pb.valid {
		return pa.valid
	}
	if !pa.valid {
		return a < b
	}
	if pa.major != pb.major {
		return pa.major < pb.major
	}
	if pa.minor != pb.minor {
		return pa.minor < pb.minor
	}
	if pa.patch != pb.patch {
		return pa.patch < pb.patch
	}
	if pa.prerelease == pb.prerelease {
		return a < b
	}
	if pa.prerelease == "" {
		return false
	}
	if pb.prerelease == "" {
		return true
	}
	ap := strings.Split(pa.prerelease, ".")
	bp := strings.Split(pb.prerelease, ".")
	for i := 0; i < len(ap) && i < len(bp); i++ {
		if ap[i] == bp[i] {
			continue
		}
		ai, aErr := strconv.Atoi(ap[i])
		bi, bErr := strconv.Atoi(bp[i])
		if aErr == nil && bErr == nil {
			return ai < bi
		}
		if aErr == nil {
			return true
		}
		if bErr == nil {
			return false
		}
		return ap[i] < bp[i]
	}
	return len(ap) < len(bp)
}

func pickEarliestGoVersion(versions []string) string {
	best := versions[0]
	for _, v := range versions[1:] {
		if compareGoVersionLess(v, best) {
			best = v
		}
	}
	return best
}
