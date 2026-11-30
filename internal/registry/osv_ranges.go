package registry

import (
	"sort"
	"strings"

	"github.com/alboumKW/vetlo/internal/lockfile"
)

type osvRangeEvent struct {
	Introduced   string `json:"introduced"`
	Fixed        string `json:"fixed"`
	LastAffected string `json:"last_affected"`
	Limit        string `json:"limit"`
}

type osvRange struct {
	Type   string          `json:"type"`
	Events []osvRangeEvent `json:"events"`
}

type osvRangeEvalResult int

const (
	osvRangeNoMatch osvRangeEvalResult = iota
	osvRangeMatch
	osvRangeGit
	osvRangeUnevaluable
)

// osvAffectedMatches reports whether an OSV affected[] entry applies to the given
// package version using explicit versions and/or structured ranges per the OSV Schema.
func osvAffectedMatches(eco lockfile.Ecosystem, version string, versions map[string]struct{}, ranges []osvRange) bool {
	if len(versions) == 0 && len(ranges) == 0 {
		return true
	}
	if len(versions) > 0 {
		if osvVersionInSet(eco, version, versions) {
			return true
		}
		if len(ranges) == 0 {
			return false
		}
		// When explicit versions were provided, also check evaluable non-GIT ranges
		// without failing open/conservatively on companion GIT commit ranges.
		for _, r := range ranges {
			if evaluateOSVRange(eco, version, r) == osvRangeMatch {
				return true
			}
		}
		return false
	}

	// len(versions) == 0 && len(ranges) > 0:
	// Match if any evaluable range contains version. Ignore GIT commit ranges when
	// another evaluable selector exists, but fail conservatively if only GIT or an
	// unparseable/unsupported range selector is present.
	evaluable := 0
	hasUnevaluable := false
	hasGit := false
	for _, r := range ranges {
		switch evaluateOSVRange(eco, version, r) {
		case osvRangeMatch:
			return true
		case osvRangeNoMatch:
			evaluable++
		case osvRangeGit:
			hasGit = true
		case osvRangeUnevaluable:
			hasUnevaluable = true
		}
	}
	if hasUnevaluable {
		return true
	}
	if evaluable == 0 && hasGit {
		return true
	}
	return false
}

func osvVersionInSet(eco lockfile.Ecosystem, version string, versions map[string]struct{}) bool {
	if _, ok := versions[version]; ok {
		return true
	}
	if eco == lockfile.EcosystemGo {
		trimmed := strings.TrimPrefix(version, "v")
		if _, ok := versions[trimmed]; ok {
			return true
		}
		if _, ok := versions["v"+trimmed]; ok {
			return true
		}
	}
	return false
}

type osvEventKind int

const (
	// Order for tie-breaking events at the exact same version:
	// fixed closes any preceding interval before introduced opens a new one,
	// and last_affected closes inclusively after introduced.
	osvEventFixed osvEventKind = iota
	osvEventIntroduced
	osvEventLastAffected
)

type parsedOSVEvent struct {
	kind    osvEventKind
	ver     string
	isStart bool // true for OSV sentinel "introduced": "0"
}

func evaluateOSVRange(eco lockfile.Ecosystem, version string, r osvRange) osvRangeEvalResult {
	typ := strings.ToUpper(strings.TrimSpace(r.Type))
	switch typ {
	case "GIT":
		return osvRangeGit
	case "SEMVER":
		return evaluateOSVRangeWithComparator(version, r.Events, compareSemver)
	case "ECOSYSTEM":
		switch eco {
		case lockfile.EcosystemPyPI:
			return evaluateOSVRangeWithComparator(version, r.Events, comparePEP440)
		case lockfile.EcosystemNPM, lockfile.EcosystemCargo, lockfile.EcosystemGo:
			return evaluateOSVRangeWithComparator(version, r.Events, compareSemver)
		default:
			return osvRangeUnevaluable
		}
	default:
		return osvRangeUnevaluable
	}
}

func evaluateOSVRangeWithComparator(target string, events []osvRangeEvent, cmp func(a, b string) (int, bool)) osvRangeEvalResult {
	if len(events) == 0 {
		return osvRangeUnevaluable
	}
	// Confirm target itself parses under the comparator.
	if _, ok := cmp(target, target); !ok {
		return osvRangeUnevaluable
	}

	parsed := make([]parsedOSVEvent, 0, len(events))
	var limits []string
	hasStarLimit := false
	hasIntroduced := false
	for _, ev := range events {
		count := 0
		if ev.Introduced != "" {
			count++
		}
		if ev.Fixed != "" {
			count++
		}
		if ev.LastAffected != "" {
			count++
		}
		if ev.Limit != "" {
			count++
		}
		if count != 1 {
			return osvRangeUnevaluable
		}
		switch {
		case ev.Introduced != "":
			hasIntroduced = true
			v := strings.TrimSpace(ev.Introduced)
			if v == "0" {
				parsed = append(parsed, parsedOSVEvent{kind: osvEventIntroduced, isStart: true})
			} else {
				if _, ok := cmp(v, v); !ok {
					return osvRangeUnevaluable
				}
				parsed = append(parsed, parsedOSVEvent{kind: osvEventIntroduced, ver: v})
			}
		case ev.Fixed != "":
			v := strings.TrimSpace(ev.Fixed)
			if _, ok := cmp(v, v); !ok {
				return osvRangeUnevaluable
			}
			parsed = append(parsed, parsedOSVEvent{kind: osvEventFixed, ver: v})
		case ev.LastAffected != "":
			v := strings.TrimSpace(ev.LastAffected)
			if _, ok := cmp(v, v); !ok {
				return osvRangeUnevaluable
			}
			parsed = append(parsed, parsedOSVEvent{kind: osvEventLastAffected, ver: v})
		case ev.Limit != "":
			v := strings.TrimSpace(ev.Limit)
			if v == "*" {
				hasStarLimit = true
				continue
			}
			if _, ok := cmp(v, v); !ok {
				return osvRangeUnevaluable
			}
			limits = append(limits, v)
		}
	}
	if !hasIntroduced {
		return osvRangeUnevaluable
	}

	// OSV evaluation algorithm step 1 (BeforeLimits): when limit events exist and none is "*",
	// target must be strictly less than at least one limit before evaluating intervals.
	if len(limits) > 0 && !hasStarLimit {
		beforeAnyLimit := false
		for _, lim := range limits {
			c, _ := cmp(target, lim)
			if c < 0 {
				beforeAnyLimit = true
				break
			}
		}
		if !beforeAnyLimit {
			return osvRangeNoMatch
		}
	}

	// Sort events chronologically by version so unsorted OSV ranges evaluate accurately.
	sort.SliceStable(parsed, func(i, j int) bool {
		a, b := parsed[i], parsed[j]
		if a.isStart != b.isStart {
			return a.isStart
		}
		if a.isStart && b.isStart {
			return a.kind < b.kind
		}
		c, _ := cmp(a.ver, b.ver)
		if c != 0 {
			return c < 0
		}
		return a.kind < b.kind
	})

	affected := false
	for _, ev := range parsed {
		switch ev.kind {
		case osvEventIntroduced:
			if ev.isStart {
				affected = true
				continue
			}
			c, _ := cmp(target, ev.ver)
			if c >= 0 {
				affected = true
			}
		case osvEventFixed:
			c, _ := cmp(target, ev.ver)
			if c >= 0 {
				affected = false
			}
		case osvEventLastAffected:
			c, _ := cmp(target, ev.ver)
			if c > 0 {
				affected = false
			}
		}
	}
	if affected {
		return osvRangeMatch
	}
	return osvRangeNoMatch
}

func isAllDigits(s string) bool {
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

func compareNumericStrings(a, b string) int {
	a = strings.TrimLeft(a, "0")
	b = strings.TrimLeft(b, "0")
	if len(a) != len(b) {
		if len(a) < len(b) {
			return -1
		}
		return 1
	}
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}

type parsedSemver struct {
	major string
	minor string
	patch string
	pre   []string
}

func parseSemver(raw string) (parsedSemver, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return parsedSemver{}, false
	}
	if s[0] == 'v' || s[0] == 'V' {
		s = s[1:]
	}
	if plus := strings.IndexByte(s, '+'); plus >= 0 {
		if plus == len(s)-1 {
			return parsedSemver{}, false
		}
		s = s[:plus]
	}
	var pre []string
	if dash := strings.IndexByte(s, '-'); dash >= 0 {
		preStr := s[dash+1:]
		if preStr == "" {
			return parsedSemver{}, false
		}
		pre = strings.Split(preStr, ".")
		for _, id := range pre {
			if id == "" {
				return parsedSemver{}, false
			}
		}
		s = s[:dash]
	}
	parts := strings.Split(s, ".")
	if len(parts) < 2 || len(parts) > 3 {
		return parsedSemver{}, false
	}
	for _, p := range parts {
		if !isAllDigits(p) {
			return parsedSemver{}, false
		}
	}
	patch := "0"
	if len(parts) == 3 {
		patch = parts[2]
	}
	return parsedSemver{
		major: parts[0],
		minor: parts[1],
		patch: patch,
		pre:   pre,
	}, true
}

func compareSemver(a, b string) (int, bool) {
	pa, okA := parseSemver(a)
	pb, okB := parseSemver(b)
	if !okA || !okB {
		return 0, false
	}
	if c := compareNumericStrings(pa.major, pb.major); c != 0 {
		return c, true
	}
	if c := compareNumericStrings(pa.minor, pb.minor); c != 0 {
		return c, true
	}
	if c := compareNumericStrings(pa.patch, pb.patch); c != 0 {
		return c, true
	}
	if len(pa.pre) == 0 && len(pb.pre) == 0 {
		return 0, true
	}
	if len(pa.pre) == 0 {
		return 1, true
	}
	if len(pb.pre) == 0 {
		return -1, true
	}
	for i := 0; i < len(pa.pre) && i < len(pb.pre); i++ {
		if pa.pre[i] == pb.pre[i] {
			continue
		}
		aNum := isAllDigits(pa.pre[i])
		bNum := isAllDigits(pb.pre[i])
		switch {
		case aNum && bNum:
			if c := compareNumericStrings(pa.pre[i], pb.pre[i]); c != 0 {
				return c, true
			}
		case aNum:
			return -1, true
		case bNum:
			return 1, true
		default:
			if pa.pre[i] < pb.pre[i] {
				return -1, true
			}
			return 1, true
		}
	}
	if len(pa.pre) < len(pb.pre) {
		return -1, true
	}
	if len(pa.pre) > len(pb.pre) {
		return 1, true
	}
	return 0, true
}

type parsedPEP440 struct {
	epoch   string
	release []string
	hasPre  bool
	preType int // 0=a, 1=b, 2=rc
	preNum  string
	hasPost bool
	postNum string
	hasDev  bool
	devNum  string
	local   []string
}

func readDigits(s string, i int) (string, int) {
	start := i
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	return s[start:i], i
}

func readLetters(s string, i int) (string, int) {
	start := i
	for i < len(s) && s[i] >= 'a' && s[i] <= 'z' {
		i++
	}
	return s[start:i], i
}

func isPEP440Sep(c byte) bool {
	return c == '.' || c == '-' || c == '_'
}

func parsePEP440(raw string) (parsedPEP440, bool) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return parsedPEP440{}, false
	}
	if s[0] == 'v' {
		s = s[1:]
		if s == "" {
			return parsedPEP440{}, false
		}
	}

	var localPart string
	if plus := strings.IndexByte(s, '+'); plus >= 0 {
		localPart = s[plus+1:]
		if localPart == "" {
			return parsedPEP440{}, false
		}
		s = s[:plus]
	}

	v := parsedPEP440{epoch: "0"}
	i := 0
	if bang := strings.IndexByte(s, '!'); bang >= 0 {
		ep := s[:bang]
		if !isAllDigits(ep) {
			return parsedPEP440{}, false
		}
		v.epoch = ep
		i = bang + 1
	}

	// Release segment: N(.N)*
	first, next := readDigits(s, i)
	if first == "" {
		return parsedPEP440{}, false
	}
	v.release = append(v.release, first)
	i = next
	for i < len(s) && s[i] == '.' {
		seg, n := readDigits(s, i+1)
		if seg == "" {
			break
		}
		v.release = append(v.release, seg)
		i = n
	}

	// Optional pre-release: [._-]?(a|alpha|b|beta|c|pre|preview|rc)[._-]?N?
	if i < len(s) {
		saved := i
		if isPEP440Sep(s[i]) {
			i++
		}
		lbl, afterLbl := readLetters(s, i)
		preKind := -1
		switch lbl {
		case "a", "alpha":
			preKind = 0
		case "b", "beta":
			preKind = 1
		case "c", "rc", "pre", "preview":
			preKind = 2
		}
		if preKind >= 0 {
			v.hasPre = true
			v.preType = preKind
			i = afterLbl
			if i < len(s) && isPEP440Sep(s[i]) {
				num, afterNum := readDigits(s, i+1)
				if num != "" {
					v.preNum = num
					i = afterNum
				} else {
					v.preNum = "0"
				}
			} else {
				num, afterNum := readDigits(s, i)
				if num != "" {
					v.preNum = num
					i = afterNum
				} else {
					v.preNum = "0"
				}
			}
		} else {
			i = saved
		}
	}

	// Optional post-release: (-N) OR ([._-]?(post|rev|r)[._-]?N?)
	if i < len(s) {
		if s[i] == '-' {
			num, afterNum := readDigits(s, i+1)
			if num != "" {
				v.hasPost = true
				v.postNum = num
				i = afterNum
			}
		}
		if !v.hasPost && i < len(s) {
			saved := i
			if isPEP440Sep(s[i]) {
				i++
			}
			lbl, afterLbl := readLetters(s, i)
			if lbl == "post" || lbl == "rev" || lbl == "r" {
				v.hasPost = true
				i = afterLbl
				if i < len(s) && isPEP440Sep(s[i]) {
					num, afterNum := readDigits(s, i+1)
					if num != "" {
						v.postNum = num
						i = afterNum
					} else {
						v.postNum = "0"
					}
				} else {
					num, afterNum := readDigits(s, i)
					if num != "" {
						v.postNum = num
						i = afterNum
					} else {
						v.postNum = "0"
					}
				}
			} else {
				i = saved
			}
		}
	}

	// Optional dev-release: [._-]?dev[._-]?N?
	if i < len(s) {
		saved := i
		if isPEP440Sep(s[i]) {
			i++
		}
		lbl, afterLbl := readLetters(s, i)
		if lbl == "dev" {
			v.hasDev = true
			i = afterLbl
			if i < len(s) && isPEP440Sep(s[i]) {
				num, afterNum := readDigits(s, i+1)
				if num != "" {
					v.devNum = num
					i = afterNum
				} else {
					v.devNum = "0"
				}
			} else {
				num, afterNum := readDigits(s, i)
				if num != "" {
					v.devNum = num
					i = afterNum
				} else {
					v.devNum = "0"
				}
			}
		} else {
			i = saved
		}
	}

	if i != len(s) {
		return parsedPEP440{}, false
	}

	if localPart != "" {
		segs := strings.FieldsFunc(localPart, func(r rune) bool {
			return r == '.' || r == '-' || r == '_'
		})
		if len(segs) == 0 {
			return parsedPEP440{}, false
		}
		// Reject leading/trailing/consecutive separators in local version.
		if isPEP440Sep(localPart[0]) || isPEP440Sep(localPart[len(localPart)-1]) {
			return parsedPEP440{}, false
		}
		for idx := 1; idx < len(localPart); idx++ {
			if isPEP440Sep(localPart[idx]) && isPEP440Sep(localPart[idx-1]) {
				return parsedPEP440{}, false
			}
		}
		for _, seg := range segs {
			for j := 0; j < len(seg); j++ {
				c := seg[j]
				if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
					return parsedPEP440{}, false
				}
			}
		}
		v.local = segs
	}

	return v, true
}

func pep440PreRank(v parsedPEP440) int {
	if !v.hasPre && !v.hasPost && v.hasDev {
		return -1
	}
	if v.hasPre {
		return 0
	}
	return 1
}

func comparePEP440(a, b string) (int, bool) {
	pa, okA := parsePEP440(a)
	pb, okB := parsePEP440(b)
	if !okA || !okB {
		return 0, false
	}
	if c := compareNumericStrings(pa.epoch, pb.epoch); c != 0 {
		return c, true
	}
	maxRel := len(pa.release)
	if len(pb.release) > maxRel {
		maxRel = len(pb.release)
	}
	for i := 0; i < maxRel; i++ {
		sa, sb := "0", "0"
		if i < len(pa.release) {
			sa = pa.release[i]
		}
		if i < len(pb.release) {
			sb = pb.release[i]
		}
		if c := compareNumericStrings(sa, sb); c != 0 {
			return c, true
		}
	}

	// Pre-release rank (matches Python packaging.version._cmpkey):
	// dev-only final (-1) < pre-release (0) < final/post (+1).
	ra, rb := pep440PreRank(pa), pep440PreRank(pb)
	if ra != rb {
		if ra < rb {
			return -1, true
		}
		return 1, true
	}
	if pa.hasPre && pb.hasPre {
		if pa.preType != pb.preType {
			if pa.preType < pb.preType {
				return -1, true
			}
			return 1, true
		}
		if c := compareNumericStrings(pa.preNum, pb.preNum); c != 0 {
			return c, true
		}
	}

	// Post-release: absent < present(postNum).
	if pa.hasPost != pb.hasPost {
		if !pa.hasPost {
			return -1, true
		}
		return 1, true
	}
	if pa.hasPost && pb.hasPost {
		if c := compareNumericStrings(pa.postNum, pb.postNum); c != 0 {
			return c, true
		}
	}

	// Dev-release: present(devNum) < absent.
	if pa.hasDev != pb.hasDev {
		if pa.hasDev {
			return -1, true
		}
		return 1, true
	}
	if pa.hasDev && pb.hasDev {
		if c := compareNumericStrings(pa.devNum, pb.devNum); c != 0 {
			return c, true
		}
	}

	// Local version: absent < present; numeric local segments > alphabetic segments.
	if len(pa.local) == 0 && len(pb.local) == 0 {
		return 0, true
	}
	if len(pa.local) == 0 {
		return -1, true
	}
	if len(pb.local) == 0 {
		return 1, true
	}
	for i := 0; i < len(pa.local) && i < len(pb.local); i++ {
		if pa.local[i] == pb.local[i] {
			continue
		}
		aNum := isAllDigits(pa.local[i])
		bNum := isAllDigits(pb.local[i])
		switch {
		case aNum && bNum:
			if c := compareNumericStrings(pa.local[i], pb.local[i]); c != 0 {
				return c, true
			}
		case aNum:
			return 1, true
		case bNum:
			return -1, true
		default:
			if pa.local[i] < pb.local[i] {
				return -1, true
			}
			return 1, true
		}
	}
	if len(pa.local) < len(pb.local) {
		return -1, true
	}
	if len(pa.local) > len(pb.local) {
		return 1, true
	}
	return 0, true
}
