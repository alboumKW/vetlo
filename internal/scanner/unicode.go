package scanner

import (
	"bytes"
	"encoding/json"
	"fmt"
	"path"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/alboumKW/vetlo/internal/finding"
)

// ScanHiddenUnicode scans text bytes for hidden bidirectional override, tag,
// zero-width, and variation-selector characters (VLT005).
func ScanHiddenUnicode(relPath string, data []byte) []finding.Finding {
	return scanHiddenUnicode(relPath, data)
}

func scanHiddenUnicode(relPath string, data []byte) []finding.Finding {
	// Strip legitimate leading UTF-8 BOM.
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})

	// Fast path: pure ASCII inputs cannot contain any non-ASCII hidden Unicode code points.
	hasNonASCII := false
	for _, b := range data {
		if b >= 0x80 {
			hasNonASCII = true
			break
		}
	}
	if !hasNonASCII {
		return nil
	}
	jsonFile := strings.EqualFold(path.Ext(relPath), ".json")

	// Decode byte-by-byte via utf8.DecodeRune so a single invalid UTF-8 byte
	// cannot disable scanning for the rest of the file.
	runes := make([]rune, 0, len(data))
	for i := 0; i < len(data); {
		r, size := utf8.DecodeRune(data[i:])
		runes = append(runes, r)
		i += size
	}

	var (
		bidiCount   int
		bidiLine    int
		tagCount    int
		tagLine     int
		zwRun       int
		zwMaxRun    int
		zwLineCount int
		zwMaxLine   int
		zwTotal     int
		zwLine      int
		vsRun       int
		vsMaxRun    int
		vsTotal     int
		vsLine      int
		curLine     = 1
		lineStart   int
		bidiChecked bool
		benignBidi  bool
	)

	for i := 0; i < len(runes); i++ {
		r := runes[i]
		if r == '\n' {
			curLine++
			lineStart = i + 1
			bidiChecked = false
			zwRun = 0
			zwLineCount = 0
			vsRun = 0
			continue
		}

		// Allow standard UTS #51 RGI subdivision flag emoji sequences only
		// (England, Scotland, Wales: U+1F3F4 + gbeng/gbsct/gbwls + U+E007F).
		if r == 0x1F3F4 {
			if end, ok := matchStandardSubdivisionFlag(runes, i); ok {
				i = end
				zwRun = 0
				vsRun = 0
				continue
			}
		}

		switch {
		case isBidiFormatting(r):
			if !bidiChecked {
				line := runes[lineStart:]
				if end := slices.Index(line, '\n'); end >= 0 {
					line = line[:end]
					if end > 0 && line[end-1] == '\r' {
						line = line[:end-1]
					}
				}
				benignBidi = bidiLineIsBenign(line, jsonFile)
				bidiChecked = true
			}
			if !benignBidi {
				bidiCount++
				if bidiLine == 0 {
					bidiLine = curLine
				}
			}
			zwRun = 0
			vsRun = 0
		case r >= 0xE0000 && r <= 0xE007F:
			tagCount++
			if tagLine == 0 {
				tagLine = curLine
			}
			zwRun = 0
			vsRun = 0
		case isInvisibleZeroWidth(r):
			// Ordinary ZWNJ/ZWJ joiners between complex-script letters (e.g. Persian/Arabic/Indic)
			// or emoji ZWJ sequences are normal orthography, not steganography. Runs of 2+
			// adjacent joiners or joiners in Latin/code text are still counted and flagged.
			if isLegitimateScriptJoiner(runes, i) || isLegitimateWordSeparator(runes, i) {
				zwRun = 0
				vsRun = 0
				continue
			}
			zwRun++
			zwLineCount++
			zwTotal++
			if zwLine == 0 {
				zwLine = curLine
			}
			if zwRun > zwMaxRun {
				zwMaxRun = zwRun
			}
			if zwLineCount > zwMaxLine {
				zwMaxLine = zwLineCount
			}
			vsRun = 0
		case isVariationSelector(r) && !(i > 0 && isStandardVariationSequence(runes[i-1], r)):
			vsRun++
			vsTotal++
			if vsLine == 0 {
				vsLine = curLine
			}
			if vsRun > vsMaxRun {
				vsMaxRun = vsRun
			}
			zwRun = 0
		default:
			zwRun = 0
			vsRun = 0
		}
	}

	var out []finding.Finding
	if bidiCount > 0 {
		out = append(out, finding.Finding{
			RuleID:   "VLT005",
			Severity: finding.SeverityCritical,
			Title:    "Bidirectional Unicode override characters detected (Trojan Source)",
			Detail:   fmt.Sprintf("found %d bidi control character(s) starting at line %d; can hide malicious code or instructions", bidiCount, bidiLine),
			File:     relPath,
			Line:     bidiLine,
		})
	}
	if tagCount > 0 {
		out = append(out, finding.Finding{
			RuleID:   "VLT005",
			Severity: finding.SeverityCritical,
			Title:    "Invisible Unicode Tag characters detected (hidden prompt injection)",
			Detail:   fmt.Sprintf("found %d invisible tag code point(s) (U+E0000..U+E007F) starting at line %d", tagCount, tagLine),
			File:     relPath,
			Line:     tagLine,
		})
	}
	if zwMaxRun >= 4 || zwMaxLine >= 10 || zwTotal >= 32 {
		out = append(out, finding.Finding{
			RuleID:   "VLT005",
			Severity: finding.SeverityCritical,
			Title:    "Suspicious invisible zero-width characters detected",
			Detail:   fmt.Sprintf("found %d total zero-width chars (max run %d, max %d/line) starting at line %d", zwTotal, zwMaxRun, zwMaxLine, zwLine),
			File:     relPath,
			Line:     zwLine,
		})
	}
	if vsMaxRun >= 4 || vsTotal >= 16 {
		out = append(out, finding.Finding{
			RuleID:   "VLT005",
			Severity: finding.SeverityCritical,
			Title:    "Suspicious invisible Unicode variation selectors detected",
			Detail:   fmt.Sprintf("found %d total variation selectors (max run %d) starting at line %d", vsTotal, vsMaxRun, vsLine),
			File:     relPath,
			Line:     vsLine,
		})
	}
	return out
}

// matchStandardSubdivisionFlag matches ONLY the three RGI Unicode subdivision
// flag emoji sequences (gbeng, gbsct, gbwls) so attackers cannot smuggle arbitrary
// hidden prompt text by wrapping it inside U+1F3F4 ... U+E007F.
func matchStandardSubdivisionFlag(runes []rune, start int) (int, bool) {
	if start+6 >= len(runes) || runes[start+6] != 0xE007F {
		return start, false
	}
	var ascii [5]byte
	for k := 0; k < 5; k++ {
		r := runes[start+1+k]
		if r < 0xE0061 || r > 0xE007A {
			return start, false
		}
		ascii[k] = byte(r - 0xE0000)
	}
	switch string(ascii[:]) {
	case "gbeng", "gbsct", "gbwls":
		return start + 6, true
	default:
		return start, false
	}
}

const (
	lre = '\u202a'
	rle = '\u202b'
	pdf = '\u202c'
	lri = '\u2066'
	rli = '\u2067'
	fsi = '\u2068'
	pdi = '\u2069'
)

func isBidiFormatting(r rune) bool {
	return (r >= lre && r <= 0x202E) || (r >= lri && r <= pdi)
}

// Check the contents of each span and its position on the line. At base level
// zero, ASCII letters and W7 digits bound the runs that L2 can reverse.
func bidiLineIsBenign(line []rune, jsonFile bool) bool {
	ltrPairs := ltrBracketPairs(line)
	var rtlOpeners uint8
	var seenRTL, afterControl, afterDelimiter bool
	afterLTR := true
	var firstStrong rune // P2 skips isolates but includes text inside embeddings.
	plainRTL, labelSeparator, spans := true, false, 0
	hasProseComma := false
	for i := 0; i < len(line); {
		r := line[i]
		var rtl, control, delimiter bool
		switch {
		case isBidiFormatting(r):
			n := bidiSpanLen(line[i:])
			if n == 0 {
				return false
			}
			spans++
			control = true
			if r == lre || r == rle {
				rtl, afterLTR = true, false
				if firstStrong == 0 {
					for _, c := range line[i+1 : i+n-1] {
						if unicode.IsLetter(c) {
							firstStrong = c
							break
						}
					}
				}
			}
			i += n
		case isASCIILetter(r) || isASCIIDigit(r) && afterLTR:
			if isASCIILetter(r) {
				if firstStrong == 0 {
					firstStrong = r
				}
				afterLTR = true
			}
			plainRTL = false
			seenRTL, afterControl, afterDelimiter, rtlOpeners = false, false, false, 0
			i++
			continue
		case isASCIIDigit(r):
			rtl, delimiter, plainRTL = true, true, false
			i++
		case isRTLWordRune(r):
			if !unicode.IsLetter(r) && (i == 0 || !isRTLWordRune(line[i-1])) {
				return false // An unanchored mark can inherit a delimiter's direction (W1).
			}
			if firstStrong == 0 {
				firstStrong = r
			}
			if labelSeparator && spans == 0 {
				plainRTL = false
			}
			rtl, afterLTR = true, false
			i++
		case r == 0x060C, (r == 0x200C || r == 0x200D) && isLegitimateScriptJoiner(line, i):
			// Arabic comma is CS. As with ASCII comma, W4 needs a digit on
			// both sides. A contextual joiner disappears under X9.
			i++
		case r == '\t' && firstStrong == 0 && spans == 0 && plainRTL:
			i++ // Leading indentation.
			continue
		case r < ' ' || r >= 0x7F:
			return false // Unknown direction, hidden mark or paragraph boundary.
		default:
			// A comma after a value in RTL prose occurs in Hebrew translations.
			proseComma := r == ',' && i > 0 && line[i-1] == pdi &&
				i+2 < len(line) && line[i+1] == ' ' && isRTLWordRune(line[i+2])
			hasProseComma = hasProseComma || proseComma
			delimiter = r != ' ' && !proseComma
			if r == ':' || r == '|' {
				plainRTL = plainRTL && !labelSeparator && spans == 0 && firstStrong != 0
				labelSeparator = true
			} else if delimiter {
				plainRTL = false
			}
			if !afterLTR && (ltrPairs == nil || !ltrPairs[i]) {
				// A W4 separator lies between its two numbers, already in the run.
				// W5 can extend the run past a number to a terminator.
				// N0 can resolve both ends of a bracket pair to RTL.
				switch r {
				case '#', '$', '%':
					rtl = true
				case '(', '[', '{':
					rtlOpeners |= bracketBit(r)
					rtl = true
				case ')', ']', '}':
					rtl = rtlOpeners&bracketBit(r) != 0
				}
			}
			i++
		}

		// Only the part from the first to the last possible RTL position can
		// reverse. Flag it if a value can cross syntax, a number or another value.
		if seenRTL || rtl {
			afterDelimiter = afterDelimiter || delimiter || (afterControl && control)
			afterControl = afterControl || control
			if rtl && afterControl && afterDelimiter {
				return false
			}
			seenRTL = true
		}
	}
	// In a paragraph with an RTL base even the boundaries can reverse. Only
	// exempt a single value in plain RTL text, optionally after a label.
	rtlProse := plainRTL && spans == 1
	if hasProseComma && !rtlProse && !(jsonFile && spans == 1 && quotedJSONField(line)) {
		return false
	}
	return spans > 0 && (firstStrong == 0 || isASCIILetter(firstStrong) || rtlProse)
}

// A comma in a quoted JSON translation cannot separate two source arguments.
func quotedJSONField(line []rune) bool {
	key, value, ok := strings.Cut(string(line), ":")
	key = strings.Trim(key, " \t")
	value = strings.Trim(strings.TrimSuffix(strings.Trim(value, " \t"), ","), " \t")
	return ok && strings.HasPrefix(key, "\"") && strings.HasPrefix(value, "\"") &&
		json.Valid([]byte(key)) && json.Valid([]byte(value))
}

// Return the length of one complete localization span, or zero. Each frame
// owns its braces and punctuation. The only nested form is a number in RTL prose.
func bidiSpanLen(line []rune) int {
	opener := line[0]
	closer := pdi
	switch opener {
	case lre, rle:
		closer = pdf
	case lri, rli, fsi:
	default:
		return 0
	}
	if len(line) < 3 {
		return 0
	}
	if (opener == rli || opener == rle || opener == fsi) && isRTLWordRune(line[1]) {
		word := false
		for i := 1; i < len(line); {
			r := line[i]
			switch {
			case isRTLWordRune(r):
				if !word && !unicode.IsLetter(r) {
					return 0
				}
				word = true
			case r == ' ' && word:
				word = false
			case r == closer && word:
				return i + 1
			case r == lri && opener != rle && i > 1 && !word:
				start := i + 1
				i = start
				for i < len(line) && isASCIIDigit(line[i]) {
					i++
				}
				if i == start || i+2 >= len(line) || line[i] != pdi || line[i+1] != ' ' || !unicode.IsLetter(line[i+2]) {
					return 0
				}
				i += 2
				continue
			default:
				return 0
			}
			i++
		}
		return 0
	}
	end := 1
	for end < len(line) && !isBidiFormatting(line[end]) {
		end++
	}
	if end == len(line) || line[end] != closer || !safeBidiValue(line[1:end], opener) {
		return 0
	}
	return end + 1
}

// An ASCII name starts with a strong L and ends with an alphanumeric. Its
// internal separators stay L under W7 and N1. Symmetric placeholder braces
// can mirror as a pair. A compound numeric field needs an LTR isolate's own
// start of sequence. FSI defaults to LRI when the field has no strong letters.
func safeBidiValue(value []rune, opener rune) bool {
	if len(value) == 0 {
		return false
	}
	if isASCIIDigit(value[0]) {
		for i := 1; i < len(value); i++ {
			if isASCIIDigit(value[i]) {
				continue
			}
			if (opener != lri && opener != fsi) || !strings.ContainsRune(".:,-\u2013", value[i]) {
				return false
			}
			if value[i] == ',' && i+1 < len(value) && value[i+1] == ' ' {
				i++
			}
			if i+1 >= len(value) || !isASCIIDigit(value[i+1]) {
				return false
			}
		}
		return true
	}
	if len(value) > 1 && value[0] == '@' && value[1] == '{' {
		if opener == rli || opener == rle {
			return false
		}
		value = value[1:]
	}
	placeholder := value[0] == '{'
	if placeholder {
		for depth := 0; depth < 2 && len(value) >= 2 && value[0] == '{' && value[len(value)-1] == '}'; depth++ {
			value = value[1 : len(value)-1]
		}
	}
	if len(value) == 0 || !isASCIILetter(value[0]) {
		return false
	}
	alnum := true
	for _, r := range value[1:] {
		if isASCIILetter(r) || isASCIIDigit(r) {
			alnum = true
			continue
		}
		if !alnum || !(r == '_' || !placeholder && strings.ContainsRune(" .@-", r)) {
			return false
		}
		alnum = false
	}
	return alnum
}

func isASCIILetter(r rune) bool {
	return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')
}

func isASCIIDigit(r rune) bool { return r >= '0' && r <= '9' }

func isRTLWordRune(r rune) bool {
	// These Arabic vowel marks have Script=Inherited and Script_Extensions=Arab Syrc.
	if (r >= 0x064B && r <= 0x0655) || r == 0x0670 {
		return true
	}
	return r >= 0x80 && unicode.In(r, unicode.Arabic, unicode.Hebrew) &&
		(unicode.IsLetter(r) || unicode.Is(unicode.Mn, r)) && !isInvisibleTextRune(r)
}

func bracketBit(r rune) uint8 {
	switch r {
	case '(', ')':
		return 1
	case '[', ']':
		return 2
	case '{', '}':
		return 4
	}
	return 0
}

// BD16 tracks at most 63 open brackets. In an LTR paragraph, a paired
// bracket enclosing an ASCII letter in the same isolating run resolves L (N0).
func ltrBracketPairs(line []rune) []bool {
	var out []bool
	var stack [63]struct{ pos, letters int }
	level, letters, depth := 0, 0, 0
	for i, r := range line {
		switch {
		case r >= lre && r <= 0x202E:
			return nil
		case r >= lri && r <= fsi:
			depth++
		case r == pdi:
			depth--
		case depth != 0:
		case r >= 0x80 && unicode.In(r, unicode.Ps, unicode.Pe):
			return nil
		case isASCIILetter(r):
			letters++
		case r == '(' || r == '[' || r == '{':
			if level == len(stack) {
				return nil
			}
			stack[level].pos, stack[level].letters = i, letters
			level++
		case r == ')' || r == ']' || r == '}':
			for k := level - 1; k >= 0; k-- {
				entry := stack[k]
				if bracketBit(line[entry.pos]) != bracketBit(r) {
					continue
				}
				if letters > entry.letters {
					if out == nil {
						out = make([]bool, len(line))
					}
					out[entry.pos], out[i] = true, true
				}
				level = k
				break
			}
		}
	}
	return out
}

// A word break needs an adjacent script letter. A final vowel mark belongs to
// its base letter. Blanks cannot supply a base or hide another invisible neighbor.
func isLegitimateWordSeparator(runes []rune, i int) bool {
	if runes[i] != 0x200B || i == 0 || i+1 == len(runes) {
		return false
	}
	left, right := i-1, i+1
	// Each space or mark run can be visited only from its two ends.
	for left >= 0 && runes[left] == ' ' {
		left--
	}
	for right < len(runes) && runes[right] == ' ' {
		right++
	}
	leftAdjacent, rightAdjacent := left == i-1, right == i+1
	wordEnd := left
	for left >= 0 && unicode.IsMark(runes[left]) && isNoSpaceScriptRune(runes[left]) {
		left--
	}
	leftBase := left >= 0 && unicode.IsLetter(runes[left]) && isNoSpaceScriptRune(runes[left])
	if left != wordEnd && !leftBase {
		return false
	}
	rightBase := right < len(runes) && unicode.IsLetter(runes[right]) && isNoSpaceScriptRune(runes[right])
	if !(leftAdjacent && leftBase || rightAdjacent && rightBase) {
		return false
	}
	// A real ASCII space can end a word at the margin, including before CRLF.
	if left < 0 || right == len(runes) {
		return true
	}
	leftMargin := !leftAdjacent && runes[left] == '\n'
	rightMargin := !rightAdjacent && (runes[right] == '\n' ||
		runes[right] == '\r' && right+1 < len(runes) && runes[right+1] == '\n')
	return (leftMargin || isVisibleOrSpace(runes[left])) && (rightMargin || isVisibleOrSpace(runes[right]))
}

func isInvisibleTextRune(r rune) bool {
	return r == utf8.RuneError || r == 0x2800 || unicode.IsControl(r) ||
		unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp, unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector)
}

func isVisibleOrSpace(r rune) bool {
	return !isInvisibleTextRune(r) && (r == ' ' || unicode.IsLetter(r) || unicode.IsNumber(r) || unicode.IsPunct(r) || unicode.IsSymbol(r))
}

func isNoSpaceScriptRune(r rune) bool {
	return unicode.In(r, unicode.Thai, unicode.Lao, unicode.Khmer, unicode.Myanmar) &&
		(unicode.IsLetter(r) || unicode.IsMark(r)) && !isInvisibleTextRune(r)
}

func isInvisibleZeroWidth(r rune) bool {
	switch r {
	case 0x17B4, 0x17B5, 0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF:
		return true
	default:
		return false
	}
}

func isLegitimateScriptJoiner(runes []rune, i int) bool {
	r := runes[i]
	if r != 0x200C && r != 0x200D {
		return false
	}
	if i <= 0 || i+1 >= len(runes) {
		return false
	}
	prev, next := runes[i-1], runes[i+1]
	if isInvisibleZeroWidth(prev) || isInvisibleZeroWidth(next) {
		return false
	}
	if isJoinerScriptRune(next) {
		left := i - 1
		for left >= 0 && unicode.IsMark(runes[left]) && isJoinerScriptRune(runes[left]) {
			left--
		}
		if left >= 0 && unicode.IsLetter(runes[left]) && isJoinerScriptRune(runes[left]) {
			return true
		}
	}
	// Standard emoji ZWJ sequences (restricted to actual emoji/symbol ranges; a standalone
	// VS16 U+FE0F is only accepted immediately after a real emoji base, never on its own).
	if r == 0x200D && isEmojiBase(next) && (isEmojiBase(prev) || (prev == 0xFE0F && i >= 2 && isEmojiBase(runes[i-2]))) {
		return true
	}
	return false
}

func isEmojiBase(r rune) bool {
	return unicode.Is(unicodeEmojiTable, r)
}

// ASCII digits, hash and star also take VS15 and VS16 in keycap emoji.
func isEmojiPresentationBase(r rune) bool {
	return isASCIIDigit(r) || r == '#' || r == '*' || isEmojiBase(r)
}

// unicodeEmojiTable contains all 1,426 non-ASCII Emoji=Yes code points from Unicode 17.0.0 emoji-data.txt.
// ASCII emoji code points (#, *, 0-9) and non-emoji symbols (such as U+2605 BLACK STAR) are excluded.
var unicodeEmojiTable = &unicode.RangeTable{
	LatinOffset: 2,
	R16: []unicode.Range16{
		{Lo: 0x00A9, Hi: 0x00A9, Stride: 1},
		{Lo: 0x00AE, Hi: 0x00AE, Stride: 1},
		{Lo: 0x203C, Hi: 0x203C, Stride: 1},
		{Lo: 0x2049, Hi: 0x2049, Stride: 1},
		{Lo: 0x2122, Hi: 0x2122, Stride: 1},
		{Lo: 0x2139, Hi: 0x2139, Stride: 1},
		{Lo: 0x2194, Hi: 0x2199, Stride: 1},
		{Lo: 0x21A9, Hi: 0x21AA, Stride: 1},
		{Lo: 0x231A, Hi: 0x231B, Stride: 1},
		{Lo: 0x2328, Hi: 0x2328, Stride: 1},
		{Lo: 0x23CF, Hi: 0x23CF, Stride: 1},
		{Lo: 0x23E9, Hi: 0x23F3, Stride: 1},
		{Lo: 0x23F8, Hi: 0x23FA, Stride: 1},
		{Lo: 0x24C2, Hi: 0x24C2, Stride: 1},
		{Lo: 0x25AA, Hi: 0x25AB, Stride: 1},
		{Lo: 0x25B6, Hi: 0x25B6, Stride: 1},
		{Lo: 0x25C0, Hi: 0x25C0, Stride: 1},
		{Lo: 0x25FB, Hi: 0x25FE, Stride: 1},
		{Lo: 0x2600, Hi: 0x2604, Stride: 1},
		{Lo: 0x260E, Hi: 0x260E, Stride: 1},
		{Lo: 0x2611, Hi: 0x2611, Stride: 1},
		{Lo: 0x2614, Hi: 0x2615, Stride: 1},
		{Lo: 0x2618, Hi: 0x2618, Stride: 1},
		{Lo: 0x261D, Hi: 0x261D, Stride: 1},
		{Lo: 0x2620, Hi: 0x2620, Stride: 1},
		{Lo: 0x2622, Hi: 0x2623, Stride: 1},
		{Lo: 0x2626, Hi: 0x2626, Stride: 1},
		{Lo: 0x262A, Hi: 0x262A, Stride: 1},
		{Lo: 0x262E, Hi: 0x262F, Stride: 1},
		{Lo: 0x2638, Hi: 0x263A, Stride: 1},
		{Lo: 0x2640, Hi: 0x2640, Stride: 1},
		{Lo: 0x2642, Hi: 0x2642, Stride: 1},
		{Lo: 0x2648, Hi: 0x2653, Stride: 1},
		{Lo: 0x265F, Hi: 0x2660, Stride: 1},
		{Lo: 0x2663, Hi: 0x2663, Stride: 1},
		{Lo: 0x2665, Hi: 0x2666, Stride: 1},
		{Lo: 0x2668, Hi: 0x2668, Stride: 1},
		{Lo: 0x267B, Hi: 0x267B, Stride: 1},
		{Lo: 0x267E, Hi: 0x267F, Stride: 1},
		{Lo: 0x2692, Hi: 0x2697, Stride: 1},
		{Lo: 0x2699, Hi: 0x2699, Stride: 1},
		{Lo: 0x269B, Hi: 0x269C, Stride: 1},
		{Lo: 0x26A0, Hi: 0x26A1, Stride: 1},
		{Lo: 0x26A7, Hi: 0x26A7, Stride: 1},
		{Lo: 0x26AA, Hi: 0x26AB, Stride: 1},
		{Lo: 0x26B0, Hi: 0x26B1, Stride: 1},
		{Lo: 0x26BD, Hi: 0x26BE, Stride: 1},
		{Lo: 0x26C4, Hi: 0x26C5, Stride: 1},
		{Lo: 0x26C8, Hi: 0x26C8, Stride: 1},
		{Lo: 0x26CE, Hi: 0x26CF, Stride: 1},
		{Lo: 0x26D1, Hi: 0x26D1, Stride: 1},
		{Lo: 0x26D3, Hi: 0x26D4, Stride: 1},
		{Lo: 0x26E9, Hi: 0x26EA, Stride: 1},
		{Lo: 0x26F0, Hi: 0x26F5, Stride: 1},
		{Lo: 0x26F7, Hi: 0x26FA, Stride: 1},
		{Lo: 0x26FD, Hi: 0x26FD, Stride: 1},
		{Lo: 0x2702, Hi: 0x2702, Stride: 1},
		{Lo: 0x2705, Hi: 0x2705, Stride: 1},
		{Lo: 0x2708, Hi: 0x270D, Stride: 1},
		{Lo: 0x270F, Hi: 0x270F, Stride: 1},
		{Lo: 0x2712, Hi: 0x2712, Stride: 1},
		{Lo: 0x2714, Hi: 0x2714, Stride: 1},
		{Lo: 0x2716, Hi: 0x2716, Stride: 1},
		{Lo: 0x271D, Hi: 0x271D, Stride: 1},
		{Lo: 0x2721, Hi: 0x2721, Stride: 1},
		{Lo: 0x2728, Hi: 0x2728, Stride: 1},
		{Lo: 0x2733, Hi: 0x2734, Stride: 1},
		{Lo: 0x2744, Hi: 0x2744, Stride: 1},
		{Lo: 0x2747, Hi: 0x2747, Stride: 1},
		{Lo: 0x274C, Hi: 0x274C, Stride: 1},
		{Lo: 0x274E, Hi: 0x274E, Stride: 1},
		{Lo: 0x2753, Hi: 0x2755, Stride: 1},
		{Lo: 0x2757, Hi: 0x2757, Stride: 1},
		{Lo: 0x2763, Hi: 0x2764, Stride: 1},
		{Lo: 0x2795, Hi: 0x2797, Stride: 1},
		{Lo: 0x27A1, Hi: 0x27A1, Stride: 1},
		{Lo: 0x27B0, Hi: 0x27B0, Stride: 1},
		{Lo: 0x27BF, Hi: 0x27BF, Stride: 1},
		{Lo: 0x2934, Hi: 0x2935, Stride: 1},
		{Lo: 0x2B05, Hi: 0x2B07, Stride: 1},
		{Lo: 0x2B1B, Hi: 0x2B1C, Stride: 1},
		{Lo: 0x2B50, Hi: 0x2B50, Stride: 1},
		{Lo: 0x2B55, Hi: 0x2B55, Stride: 1},
		{Lo: 0x3030, Hi: 0x3030, Stride: 1},
		{Lo: 0x303D, Hi: 0x303D, Stride: 1},
		{Lo: 0x3297, Hi: 0x3297, Stride: 1},
		{Lo: 0x3299, Hi: 0x3299, Stride: 1},
	},
	R32: []unicode.Range32{
		{Lo: 0x1F004, Hi: 0x1F004, Stride: 1},
		{Lo: 0x1F0CF, Hi: 0x1F0CF, Stride: 1},
		{Lo: 0x1F170, Hi: 0x1F171, Stride: 1},
		{Lo: 0x1F17E, Hi: 0x1F17F, Stride: 1},
		{Lo: 0x1F18E, Hi: 0x1F18E, Stride: 1},
		{Lo: 0x1F191, Hi: 0x1F19A, Stride: 1},
		{Lo: 0x1F1E6, Hi: 0x1F1FF, Stride: 1},
		{Lo: 0x1F201, Hi: 0x1F202, Stride: 1},
		{Lo: 0x1F21A, Hi: 0x1F21A, Stride: 1},
		{Lo: 0x1F22F, Hi: 0x1F22F, Stride: 1},
		{Lo: 0x1F232, Hi: 0x1F23A, Stride: 1},
		{Lo: 0x1F250, Hi: 0x1F251, Stride: 1},
		{Lo: 0x1F300, Hi: 0x1F321, Stride: 1},
		{Lo: 0x1F324, Hi: 0x1F393, Stride: 1},
		{Lo: 0x1F396, Hi: 0x1F397, Stride: 1},
		{Lo: 0x1F399, Hi: 0x1F39B, Stride: 1},
		{Lo: 0x1F39E, Hi: 0x1F3F0, Stride: 1},
		{Lo: 0x1F3F3, Hi: 0x1F3F5, Stride: 1},
		{Lo: 0x1F3F7, Hi: 0x1F4FD, Stride: 1},
		{Lo: 0x1F4FF, Hi: 0x1F53D, Stride: 1},
		{Lo: 0x1F549, Hi: 0x1F54E, Stride: 1},
		{Lo: 0x1F550, Hi: 0x1F567, Stride: 1},
		{Lo: 0x1F56F, Hi: 0x1F570, Stride: 1},
		{Lo: 0x1F573, Hi: 0x1F57A, Stride: 1},
		{Lo: 0x1F587, Hi: 0x1F587, Stride: 1},
		{Lo: 0x1F58A, Hi: 0x1F58D, Stride: 1},
		{Lo: 0x1F590, Hi: 0x1F590, Stride: 1},
		{Lo: 0x1F595, Hi: 0x1F596, Stride: 1},
		{Lo: 0x1F5A4, Hi: 0x1F5A5, Stride: 1},
		{Lo: 0x1F5A8, Hi: 0x1F5A8, Stride: 1},
		{Lo: 0x1F5B1, Hi: 0x1F5B2, Stride: 1},
		{Lo: 0x1F5BC, Hi: 0x1F5BC, Stride: 1},
		{Lo: 0x1F5C2, Hi: 0x1F5C4, Stride: 1},
		{Lo: 0x1F5D1, Hi: 0x1F5D3, Stride: 1},
		{Lo: 0x1F5DC, Hi: 0x1F5DE, Stride: 1},
		{Lo: 0x1F5E1, Hi: 0x1F5E1, Stride: 1},
		{Lo: 0x1F5E3, Hi: 0x1F5E3, Stride: 1},
		{Lo: 0x1F5E8, Hi: 0x1F5E8, Stride: 1},
		{Lo: 0x1F5EF, Hi: 0x1F5EF, Stride: 1},
		{Lo: 0x1F5F3, Hi: 0x1F5F3, Stride: 1},
		{Lo: 0x1F5FA, Hi: 0x1F64F, Stride: 1},
		{Lo: 0x1F680, Hi: 0x1F6C5, Stride: 1},
		{Lo: 0x1F6CB, Hi: 0x1F6D2, Stride: 1},
		{Lo: 0x1F6D5, Hi: 0x1F6D8, Stride: 1},
		{Lo: 0x1F6DC, Hi: 0x1F6E5, Stride: 1},
		{Lo: 0x1F6E9, Hi: 0x1F6E9, Stride: 1},
		{Lo: 0x1F6EB, Hi: 0x1F6EC, Stride: 1},
		{Lo: 0x1F6F0, Hi: 0x1F6F0, Stride: 1},
		{Lo: 0x1F6F3, Hi: 0x1F6FC, Stride: 1},
		{Lo: 0x1F7E0, Hi: 0x1F7EB, Stride: 1},
		{Lo: 0x1F7F0, Hi: 0x1F7F0, Stride: 1},
		{Lo: 0x1F90C, Hi: 0x1F93A, Stride: 1},
		{Lo: 0x1F93C, Hi: 0x1F945, Stride: 1},
		{Lo: 0x1F947, Hi: 0x1F9FF, Stride: 1},
		{Lo: 0x1FA70, Hi: 0x1FA7C, Stride: 1},
		{Lo: 0x1FA80, Hi: 0x1FA8A, Stride: 1},
		{Lo: 0x1FA8E, Hi: 0x1FAC6, Stride: 1},
		{Lo: 0x1FAC8, Hi: 0x1FAC8, Stride: 1},
		{Lo: 0x1FACD, Hi: 0x1FADC, Stride: 1},
		{Lo: 0x1FADF, Hi: 0x1FAEA, Stride: 1},
		{Lo: 0x1FAEF, Hi: 0x1FAF8, Stride: 1},
	},
}

func isJoinerScriptRune(r rune) bool {
	return (unicode.IsLetter(r) || unicode.IsMark(r)) && !isInvisibleTextRune(r) && unicode.In(r,
		unicode.Arabic,
		unicode.Syriac,
		unicode.Devanagari,
		unicode.Bengali,
		unicode.Gurmukhi,
		unicode.Gujarati,
		unicode.Oriya,
		unicode.Tamil,
		unicode.Telugu,
		unicode.Kannada,
		unicode.Malayalam,
		unicode.Sinhala,
		unicode.Myanmar,
		unicode.Khmer,
	)
}

func isVariationSelector(r rune) bool {
	return (r >= 0xFE00 && r <= 0xFE0F) || (r >= 0xE0100 && r <= 0xE01EF)
}

// isStandardVariationSequence reports whether a selector picks a documented style of the
// visible character directly before it: text (VS15) or emoji (VS16) style, or one of the
// 14 math symbols that HTML named character references pair with VS1. Each selector needs
// its own base, so the second selector in a row still counts.
func isStandardVariationSequence(base, selector rune) bool {
	switch selector {
	case 0xFE0E, 0xFE0F:
		return isEmojiPresentationBase(base)
	case 0xFE00:
		switch base {
		case 0x2229, 0x222A, 0x2268, 0x2269, 0x228A, 0x228B, 0x2293, 0x2294,
			0x22DA, 0x22DB, 0x2AAC, 0x2AAD, 0x2ACB, 0x2ACC:
			return true
		}
	}
	return false
}
