package scanner

import (
	"bytes"
	"fmt"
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
	)

	for i := 0; i < len(runes); i++ {
		r := runes[i]
		if r == '\n' {
			curLine++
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
		case isBidiOverride(r):
			bidiCount++
			if bidiLine == 0 {
				bidiLine = curLine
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
			if isLegitimateScriptJoiner(runes, i) {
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
		case isVariationSelector(r):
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

func isBidiOverride(r rune) bool {
	return (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069)
}

func isInvisibleZeroWidth(r rune) bool {
	switch r {
	case 0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF:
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
	if isJoinerScriptRune(prev) && isJoinerScriptRune(next) {
		return true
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
	return unicode.In(r,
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
	// Skip FE0F (standard emoji presentation selector) from total count by only counting
	// steganographic variation selectors (U+E0100..U+E01EF) and non-FE0F selectors (U+FE00..U+FE0E).
	return (r >= 0xFE00 && r <= 0xFE0E) || (r >= 0xE0100 && r <= 0xE01EF)
}
