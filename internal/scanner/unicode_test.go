package scanner

import (
	"fmt"
	"html"
	"strings"
	"testing"

	"github.com/alboumKW/vetlo/internal/finding"
)

func TestHiddenUnicodeRightToLeftAndNoSpaceScripts(t *testing.T) {
	ch := func(r rune) string { return string(rune(r)) }
	var (
		lri, rli, fsi, pdi = ch(0x2066), ch(0x2067), ch(0x2068), ch(0x2069)
		lre, rle, pdf      = ch(0x202A), ch(0x202B), ch(0x202C)
		lro, rlo           = ch(0x202D), ch(0x202E)
		zwsp, zwnj, zwj    = ch(0x200B), ch(0x200C), ch(0x200D)
	)
	khmer := strings.Builder{}
	for i := 0; i < 40; i++ {
		fmt.Fprintf(&khmer, "  \"k%d\": \"ភាសា%sខ្មែរ%s\",\n", i, zwsp, zwsp)
	}

	// Normal text: isolates and embeddings around numbers, names and placeholders in
	// right-to-left languages, and zero width spaces between words of Thai, Khmer, Lao
	// and Myanmar. Each of these was CRITICAL before.
	benign := []struct{ name, path, text string }{
		{"Arabic email template", "templates/live.ar.txt", "أهلا " + fsi + "{{owner_name}}" + pdi + "،\nللمساعدة: " + fsi + "{{support_email}}" + pdi + "\nسهلة | " + fsi + "no-reply@sahla.live" + pdi + "\n"},
		{"English email template", "templates/live.en.txt", "Hi " + fsi + "{{owner_name}}" + pdi + ", your store " + fsi + "{{business_name}}" + pdi + " is live.\n"},
		{"Go string table", "internal/i18n/i18n.go", "\t\"pin.hint\": {\"Example: 29.3375, 48.0758\", \"مثال: " + lri + "29.3375, 48.0758" + pdi + "\"},\n"},
		{"Hebrew locale", "locales/he.json", "  \"greeting\": \"שלום " + fsi + "{name}" + pdi + ", ההזמנה מוכנה\",\n"},
		{"Urdu locale with RLI", "locales/ur.yml", "notice: " + rli + "آپ کا آرڈر " + lri + "12" + pdi + " منٹ میں" + pdi + "\n"},
		{"Persian embedding", "locales/fa.json", "  \"title\": \"" + rle + "{name}" + pdf + " به مجموعه" + zwnj + "ای افزودتان\",\n"},
		{"Persian embedding mid-string", "locales/fa.yml", "  browse: مرور فرسته" + zwnj + "ها از " + lre + "@{name}" + pdf + " در اینجا\n"},
		{"bracket after RTL text", "snapshot.yml", "- radio \"حدد وقت اليوم " + lri + "07:00" + ch(0x2013) + "07:30" + pdi + "\" [checked]\n"},
		{"Thai", "locales/th.json", "\"x\": \"" + strings.Repeat("ภาษา"+zwsp+"ไทย"+zwsp+"เขียน"+zwsp+"ติดกัน ", 20) + "\",\n"},
		{"Khmer before a quote", "locales/km.json", khmer.String()},
		{"Lao", "locales/lo.md", strings.Repeat("ພາສາ"+zwsp+"ລາວ"+zwsp+" ", 40) + "\n"},
		{"Myanmar", "locales/my.txt", strings.Repeat("မြန်မာ"+zwsp+"ဘာသာ ", 40) + "\n"},
		{"clean opencode.jsonc", "opencode.jsonc", "{\n  // Arabic comment: أهلا " + fsi + "{{name}}" + pdi + "\n  \"model\": \"a/b\"\n}\n"},
	}
	if !IsUnicodeTextPath("opencode.jsonc") || !IsUnicodeTextPath(".opencode/tui.jsonc") {
		t.Fatalf("expected .jsonc files to be scanned by VLT005")
	}
	for _, c := range benign {
		if got := ScanFile(c.path, []byte(c.text)); len(got) != 0 {
			t.Errorf("%s: expected no findings, got %+v", c.name, got)
		}
	}

	// Each of these can show text out of its real place, or is a malformed control
	// sequence: it must stay CRITICAL.
	bidi := []struct{ name, path, text string }{
		{"Trojan Source commenting-out", "auth.js", "/*" + rlo + " } " + lri + "if (isAdmin)" + pdi + " " + lri + " begin admins only */\n"},
		{"Trojan Source in opencode.jsonc", "opencode.jsonc", "{\n  /*" + rlo + " } " + lri + "if (isAdmin)" + pdi + " */\n  \"model\": \"a/b\"\n}\n"},
		{"Trojan Source in tui.jsonc", ".opencode/tui.jsonc", "{\n  // " + rlo + " hidden\n  \"theme\": \"dark\"\n}\n"},
		{"isolates hide code in a comment", "main.go", "/*ب" + lri + "*/" + pdi + "ب" + lri + "=1;evil();_=" + pdi + "ب" + lri + "/*" + pdi + "ب*/\n"},
		{"isolates swap two arguments", "main.go", "check(\"ب" + lri + "admin" + pdi + "\", \"" + lri + "user" + pdi + "ب\")\n"},
		{"isolate holds a quote", "main.go", "x := \"ب" + lri + "\" + evil + \"" + pdi + "\"\n"},
		{"isolate left open", "web_test.go", "strings.Contains(body, \"See where " + fsi + "Ahmad is\")\n"},
		{"PDI without opener", "a.txt", "ب " + pdi + " ب\n"},
		{"two PDF without opener", "fa.json", "  \"m\": \"پیام به " + pdf + "@{name}" + pdf + "\",\n"},
		{"override even when closed", "a.txt", "x " + lro + "abc" + pdf + " y\n"},
		{"override inside Hebrew", "he.json", "  \"about\": \"" + rlo + "אודות " + lro + "{domain}\",\n"},
		{"embedding left open", "fa.json", "  \"x\": \"" + rle + "{name} متن\",\n"},
		{"isolate inside embedding", "a.txt", "ب " + rle + "a" + lri + "b" + pdi + pdf + " ب\n"},
		{"embedding inside embedding", "a.txt", rle + "a" + lre + "b" + pdf + pdf + "\n"},
		{"SQL comment inside isolate", "q.sql", "ب" + lri + "a--b" + pdi + "ب\n"},
		{"C++ comment inside isolate", "a.php", "ب" + lri + "a//b" + pdi + "ب\n"},
		{"hash inside embedding", "fa.yml", "  status: فرسته " + lre + "#%{id}" + pdf + "\n"},
		{"shell separators inside isolate", "run.sh", "ب; " + lri + " ; rm -rf ~ ; " + pdi + " ; # ب\n"},
		{"line separator on the line", "a.js", "ب" + lri + "a" + pdi + ch(0x2028) + "ب\n"},
		{"carriage return on the line", "a.js", "ب" + lri + "a" + pdi + "\rب\n"},
		{"unbalanced brace inside isolate", "A.java", "ب" + lri + "}" + pdi + " ب2 ب3\n"},
		{"braces in the wrong order inside isolate", "A.java", "ب" + lri + "}{" + pdi + " ب2 ب3\n"},
		{"template substitution inside isolate", "preview.js", "span: (a) => `ب " + lri + "${a}" + pdi + " ب`,\n"},
		{"nesting deeper than 16", "a.txt", "ب" + strings.Repeat(lri, 17) + "a" + strings.Repeat(pdi, 17) + "ب\n"},
		// The shortest lines each part of the rule exists for, found by checking it
		// against a UAX #9 reference implementation.
		{"digit after RTL text (W7)", "a.txt", "ب\"" + lri + "a" + pdi + "1\n"},
		{"bracket pair around RTL text (N0)", "a.txt", "ب(1" + lri + "a" + pdi + ")\n"},
		{"embedding next to a bracket", "a.txt", rle + "a" + pdf + "(1\n"},
		{"terminator next to a digit (W5)", "a.txt", rle + "a" + pdf + " 1#\n"},
		{"double dash next to an embedding", "a.txt", rle + "a" + pdf + "--1\n"},
		{"double slash next to an embedding", "a.txt", rle + "a" + pdf + "//1\n"},
	}
	for _, c := range bidi {
		got := ScanFile(c.path, []byte(c.text))
		if len(got) != 1 || got[0].RuleID != "VLT005" || got[0].Severity != finding.SeverityCritical || !strings.Contains(got[0].Title, "Bidirectional") {
			t.Errorf("%s: expected one CRITICAL VLT005 bidi finding, got %+v", c.name, got)
		}
	}

	// One exempt line must not hide a dangerous line elsewhere in the same file, and
	// the finding must point at the dangerous line.
	mixed := "أهلا " + fsi + "{{owner_name}}" + pdi + "\n/*" + rlo + " } */\n"
	if got := ScanFile("mixed.txt", []byte(mixed)); len(got) != 1 || got[0].Line != 2 || !strings.Contains(got[0].Detail, "found 1 bidi") {
		t.Errorf("mixed file: expected one finding at line 2 counting 1 control, got %+v", got)
	}

	// Zero width spaces that do not mark a word break are still counted.
	zw := []struct{ name, path, text string }{
		{"run inside Thai", "th.json", "ไทย" + strings.Repeat(zwsp, 4) + "ไทย\n"},
		{"next to another invisible", "th.md", strings.Repeat("ไทย"+zwsp+zwj+"ไทย ", 40) + "\n"},
		{"between Latin letters", "README.md", strings.Repeat("a"+zwsp+"b ", 40) + "\n"},
		{"between Han characters", "zh.md", strings.Repeat("中"+zwsp+"文", 40) + "\n"},
	}
	for _, c := range zw {
		got := ScanFile(c.path, []byte(c.text))
		if len(got) != 1 || got[0].RuleID != "VLT005" || !strings.Contains(got[0].Title, "zero-width") {
			t.Errorf("%s: expected one VLT005 zero-width finding, got %+v", c.name, got)
		}
	}
}

func TestBidiSpanBoundaries(t *testing.T) {
	for _, tc := range []struct{ name, text string }{
		{"RTL neutral prefix", "\u2067!Label\u2069"},
		{"RTL numeric fields", "\u202b1 - 2\u202c"},
		{"RTL leading number and Latin name", "\u20670 ,name\u2069"},
		{"first strong RTL mixed with Latin", "\u2068שם name אחד\u2069"},
		{"LTR mixed with RTL", "\u2066left שם right\u2069"},
		{"slash in value", "ب\u2066a/b\u2069ب"},
		{"percent in value", "ب\u2066100%\u2069ب"},
		{"slash beside value", "ب/\u2066name\u2069ب"},
		{"percent beside value", "ب%\u2066name\u2069ب"},
		{"nested slashes", "ب\u2066/\u2066/\u2069 label\u2069ب"},
		{"nested dashes", "ب\u2066-\u2066-\u2069 label\u2069ب"},
		{"brace across frame", "ب\u2066{\u2067a}\u2069\u2069ب"},
		{"empty span", "\u2066\u2069"},
		{"digit across span", "label: ب 9 \u2066name\u2069 ب"},
		{"two values in RTL run", "label: ب \u2066one\u2069 \u2066two\u2069 ב"},
		{"RTL paragraph with source punctuation", "ب (\u2066name\u2069) label"},
		{"unknown quote in RTL run", "label: ב «\u2066name\u2069 ב"},
		{"comma between source arguments", "name(ב \u2066one\u2069, ב)"},
		{"quoted field in source text", "  \"label\": \"שלום \u2068{name}\u2069, היי\","},
		{"dangling carriage return", "label \u2066name\u2069\r"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := ScanHiddenUnicode("labels.txt", []byte(tc.text))
			if len(got) != 1 || got[0].Severity != finding.SeverityCritical || !strings.Contains(got[0].Title, "Bidirectional") {
				t.Fatalf("expected a critical bidi finding, got %+v", got)
			}
		})
	}
	for _, mark := range []rune{0x85, 0x9b, 0x200e, 0x200f, 0x061c, 0x2060, 0x034f, 0xfe0f, 0x2800, 0xfffd} {
		for _, sample := range []string{"\u2067word%slabel\u2069", "\u2066word\u2069%slabel"} {
			data := []byte(fmt.Sprintf(sample, string(mark)))
			if got := ScanHiddenUnicode("AGENTS.md", data); len(got) != 1 || !strings.Contains(got[0].Title, "Bidirectional") {
				t.Errorf("U+%04X in %q: expected a bidi finding, got %+v", mark, sample, got)
			}
		}
	}
}

func TestWordBreakRequiresVisibleText(t *testing.T) {
	for _, mark := range []rune{0x17b4, 0x17b5, 0x034f, 0x115f, 0x1160, 0x180e, 0x2028, 0x2029, 0x2800, 0x3164, 0xffa0, 0x9b, 0xfe0f, 0xfffd} {
		for _, pair := range []string{"ก\u200b%s", "%s\u200bก", "ก\u200b  %s", "%s  \u200bก"} {
			data := []byte(strings.Repeat(fmt.Sprintf(pair, string(mark))+"\n", 32))
			if got := ScanHiddenUnicode("README.md", data); len(got) == 0 || !strings.Contains(got[0].Title, "zero-width") {
				t.Errorf("U+%04X in %q: missing zero-width finding", mark, pair)
			}
		}
	}
	for _, mark := range []rune{0x17b4, 0x17b5} {
		for _, joiner := range []rune{0x200b, 0x200c, 0x200d} {
			data := []byte(strings.Repeat(string([]rune{mark, joiner}), 40))
			if got := ScanHiddenUnicode("app.js", data); len(got) != 1 || !strings.Contains(got[0].Title, "zero-width") {
				t.Errorf("U+%04X beside U+%04X: expected a zero-width finding", mark, joiner)
			}
		}
	}
}

func TestBidiLocalizationValues(t *testing.T) {
	for _, text := range []string{
		"Name: \u2067First Last\u2069\n",
		"Name: \u202b{{owner_name2}}\u202c\r\n",
		"Name: \u2068{name}\u2069",
		"Time: \u206807:00-07:30\u2069",
		"Notice: \u2068שלום \u206612\u2069 דקות\u2069",
		"Notice: \u2067مَرْحَبًا\u2069",
		"مرحبا: \u2068{name}\u2069،",
		"المجموع \u206612\u2069",
	} {
		if got := ScanHiddenUnicode("labels.txt", []byte(text)); len(got) != 0 {
			t.Errorf("localization value %q: got %+v", text, got)
		}
	}
	for _, text := range []string{
		"\u2066name\u202c", "\u202bname\u2069", "\u2066\u2069", "\u2068{name}}\u2069",
		"\u2067@{name}\u2069", "\u202bname_\u202c", "\u2067-1\u2069",
		"\u2067א \u20661-2\u2069 ב\u2069", "\u2067א \u206612\u2069 34\u2069",
		"\u2067א \u206612\u2069 \u206634\u2069 ב\u2069", "\u2067א \u2066\u2069 ב\u2069",
		"label ב + \u2066name\u2069 ב", "label ב = \u2066name\u2069 ב",
		"label ב , \u2066name\u2069 ב", "label ב\t\u2066name\u2069",
		"\u2067\u064eسلام\u2069", "label:\u064e \u2066name\u2069",
		"\u2066name\u2069" + string([]byte{0xff}),
	} {
		if got := ScanHiddenUnicode("labels.txt", []byte(text)); len(got) != 1 || !strings.Contains(got[0].Title, "Bidirectional") {
			t.Errorf("unexpected result for %q: %+v", text, got)
		}
	}
}

func TestWordBreakAccounting(t *testing.T) {
	for _, text := range []string{
		"ดี\u200bมาก", "ดี\u200b \r\n", " ກ\u200bຂ ", "ភាសា\u200bខ្មែរ", "မြန်မာ\u200bဘာသာ",
	} {
		if got := ScanHiddenUnicode("locale.txt", []byte(strings.Repeat(text+"\n", 40))); len(got) != 0 {
			t.Errorf("word break in %q: got %+v", text, got)
		}
	}
	for _, text := range []string{"ก\u200b  \u200bก", "\u0e35\u200b\u0e35", "๙\u200b๙", "๚\u200b!"} {
		if got := ScanHiddenUnicode("locale.txt", []byte(strings.Repeat(text+"\n", 32))); len(got) == 0 || !strings.Contains(got[0].Title, "zero-width") {
			t.Errorf("expected a zero-width finding for %q", text)
		}
	}
	benign := strings.Repeat("ภาษา\u200bไทย ", 40) + "\r\n"
	for _, tc := range []struct{ suffix, want string }{
		{"\u17b4", "zero-width"}, {"\u17b5", "zero-width"}, {"\ufe0f", "variation selectors"},
		{"☀\ufe0f", ""}, {"1\ufe0f\u20e3", ""},
	} {
		got := ScanHiddenUnicode("locale.txt", []byte(strings.Repeat("ภาษา\u200bไทย"+tc.suffix+"\n", 32)))
		if tc.want == "" && len(got) != 0 || tc.want != "" && (len(got) != 1 || !strings.Contains(got[0].Title, tc.want)) {
			t.Errorf("word break with suffix %q: got %+v", tc.suffix, got)
		}
	}
	for _, n := range []int{9, 10} {
		got := ScanHiddenUnicode("locale.txt", []byte(benign+strings.Repeat("x\u200b ", n)))
		if n == 9 && len(got) != 0 || n == 10 && (len(got) != 1 || got[0].Line != 2 || !strings.Contains(got[0].Detail, "10 total")) {
			t.Errorf("%d unrecognized breaks on line 2: got %+v", n, got)
		}
	}
}

func TestBidiLongBracketLine(t *testing.T) {
	// Catch per-bracket allocation on a small input before scanning the full
	// file limit. Allocation counts do not depend on the speed of the runner.
	prefix, suffix := "label: ب", "\u2066a\u2069"
	small := []rune(prefix + strings.Repeat("(", 4096) + suffix)
	if allocs := testing.AllocsPerRun(2, func() {
		if !bidiLineIsBenign(small, false) {
			t.Fatal("expected a label at the end of the line")
		}
	}); allocs > 4 {
		t.Fatalf("bracket scan made %.0f allocations", allocs)
	}
	last := suffix + "ב"
	full := []byte(prefix + strings.Repeat("(", (2<<20)-len(prefix)-len(last)) + last)
	got := ScanHiddenUnicode("labels.txt", full)
	if len(got) != 1 || got[0].Line != 1 || !strings.Contains(got[0].Detail, "found 2 bidi") {
		t.Fatalf("expected both controls on the 2 MiB line, got %+v", got)
	}
}

// Every HTML entity whose value holds a variation selector, as in the entity tables that
// HTML parsers and Markdown renderers ship.
var entitiesWithSelector = []string{
	"caps", "cups", "gesl", "gvertneqq", "gvnE", "lates", "lesg", "lvertneqq", "lvnE", "smtes",
	"sqcaps", "sqcups", "varsubsetneq", "varsubsetneqq", "varsupsetneq", "varsupsetneqq",
	"vsubnE", "vsubne", "vsupnE", "vsupne",
}

func TestStandardVariationSequences(t *testing.T) {
	var table strings.Builder
	for _, name := range entitiesWithSelector {
		value := html.UnescapeString("&" + name + ";")
		if !strings.HasSuffix(value, "\ufe00") {
			t.Fatalf("&%s; = %+q, expected a value that ends in U+FE00", name, value)
		}
		fmt.Fprintf(&table, "  %q: \"%s\",\n", name, value)
	}
	for _, tc := range []struct{ name, path, text string }{
		{"HTML entity table", "maps/entities.json", "{\n" + table.String() + "  \"amp\": \"&\"\n}\n"},
		{"HTML entity table on one line", "entities.js", strings.ReplaceAll(table.String(), "\n", "")},
		{"text style check marks", "watch.test.js", strings.Repeat("  \u2716\ufe0e failed \u2714\ufe0e passed\n", 25)},
		{"text style beside emoji style", "README.md", strings.Repeat("\u2600\ufe0e \u2600\ufe0f\n", 40)},
	} {
		if got := ScanFile(tc.path, []byte(tc.text)); len(got) != 0 {
			t.Errorf("%s: expected no findings, got %+v", tc.name, got)
		}
	}

	// Only the selector that directly follows its own base is part of a standard sequence.
	for _, tc := range []struct{ name, text, detail string }{
		{"U+FE00 after ASCII", strings.Repeat("a\ufe00", 16), "found 16 total"},
		{"U+FE0E after ASCII", strings.Repeat("a\ufe0e", 16), "found 16 total"},
		{"U+FE00 after an emoji", strings.Repeat("\u2716\ufe00", 16), "found 16 total"},
		{"U+FE0E after a math symbol", strings.Repeat("\u2269\ufe0e", 16), "found 16 total"},
		{"U+FE00 after a math symbol with no such entity", strings.Repeat("\u2264\ufe00", 16), "found 16 total"},
		{"other selectors after a math symbol", strings.Repeat("\u2269\ufe01", 16), "found 16 total"},
		{"supplementary selectors after a math symbol", strings.Repeat("\u2269\U000e0100", 16), "found 16 total"},
		{"second selector after a math symbol", strings.Repeat("\u2269\ufe00\ufe00", 16), "found 16 total"},
		{"second selector after an emoji", strings.Repeat("\u2716\ufe0e\ufe0f", 16), "found 16 total"},
		{"run after a math symbol", "\u2269\ufe00\ufe00\ufe00\ufe00\ufe00", "found 4 total variation selectors (max run 4)"},
		{"run after an emoji", "\u2716\ufe0e\ufe0e\ufe0f\ufe0e\ufe0f", "found 4 total variation selectors (max run 4)"},
		{"selector at the start of a line", strings.Repeat("\u2269\n\ufe00", 16), "found 16 total"},
	} {
		got := ScanFile("AGENTS.md", []byte(tc.text+"\n"))
		if len(got) != 1 || got[0].RuleID != "VLT005" || got[0].Severity != finding.SeverityCritical || !strings.Contains(got[0].Detail, tc.detail) {
			t.Errorf("%s: expected one CRITICAL VLT005 with %q, got %+v", tc.name, tc.detail, got)
		}
	}
	// 15 other selectors stay below the limit, and standard sequences do not add to them.
	mixed := strings.Repeat("a\ufe00", 15) + "\n" + table.String()
	if got := ScanFile("notes.md", []byte(mixed)); len(got) != 0 {
		t.Errorf("15 other selectors: expected no findings, got %+v", got)
	}
	if got := ScanFile("notes.md", []byte(mixed+"a\ufe00\n")); len(got) != 1 || !strings.Contains(got[0].Detail, "found 16 total") {
		t.Errorf("16 other selectors beside an entity table: expected one finding, got %+v", got)
	}
}
