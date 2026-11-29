package scanner

import (
	"fmt"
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
