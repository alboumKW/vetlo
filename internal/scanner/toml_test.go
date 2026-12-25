package scanner

import (
	"reflect"
	"strings"
	"testing"
)

func TestDecodeTOMLTreeValid(t *testing.T) {
	type m = map[string]any
	tests := []struct {
		name string
		in   string
		want m
	}{
		{"empty", "", m{}},
		{"only comment and BOM", "\ufeff# hi\n\n", m{}},
		{"scalars", "a = true\nb = false\nn = 5\nf = -1.5e3\nh = 0xff\ni = +inf\nx = nan\nd = 1979-05-27T07:32:00Z\ne = 1979-05-27 07:32:00 # c\nt = 07:32:00", m{
			"a": true, "b": false, "n": tomlScalar("5"), "f": tomlScalar("-1.5e3"), "h": tomlScalar("0xff"),
			"i": tomlScalar("+inf"), "x": tomlScalar("nan"), "d": tomlScalar("1979-05-27T07:32:00Z"),
			"e": tomlScalar("1979-05-27 07:32:00"), "t": tomlScalar("07:32:00"),
		}},
		{"nested tables and CRLF", "[a.b]\r\nx = 'y'\r\n[a]\r\nz = \"w\"\r\n", m{"a": m{"b": m{"x": "y"}, "z": "w"}}},
		{"dotted and quoted keys", "\"a.b\".c = 1\n'q'.\"r s\" = '#'\nq . t = 2\n[ x . \"y.z\" ]\nk-1_ = ''", m{
			"a.b": m{"c": tomlScalar("1")},
			"q":   m{"r s": "#", "t": tomlScalar("2")},
			"x":   m{"y.z": m{"k-1_": ""}},
		}},
		{"subtable of dotted table", "[fruit]\napple.color = 'red'\n[fruit.apple.texture]\nsmooth = true", m{
			"fruit": m{"apple": m{"color": "red", "texture": m{"smooth": true}}},
		}},
		{"dotted key extends implicit super-table", "[a.b.c]\nz = 9\n[a]\nb.d = 1\nb.e = 2", m{
			"a": m{"b": m{"c": m{"z": tomlScalar("9")}, "d": tomlScalar("1"), "e": tomlScalar("2")}},
		}},
		{"subtable after dotted key extends implicit super-table", "[a.b.c]\nz = 9\n[a]\nb.d = 1\n[a.b.e]\nw = 2", m{
			"a": m{"b": m{"c": m{"z": tomlScalar("9")}, "d": tomlScalar("1"), "e": m{"w": tomlScalar("2")}}},
		}},
		{"array of tables", "[[hooks.PreToolUse]]\nmatcher = \"^Bash$\"\n[[hooks.PreToolUse.hooks]]\ntype = \"command\"\ncommand = \"a\"\n[[hooks.PreToolUse.hooks]]\ncommand = \"b\"\n[[hooks.PreToolUse]]\nhooks = []", m{
			"hooks": m{"PreToolUse": []any{
				m{"matcher": "^Bash$", "hooks": []any{m{"type": "command", "command": "a"}, m{"command": "b"}}},
				m{"hooks": []any{}},
			}},
		}},
		{"header below last array element", "[[a]]\nn = 1\n[a.b]\nx = 1\n[[a]]\n[a.b]\nx = 2", m{
			"a": []any{m{"n": tomlScalar("1"), "b": m{"x": tomlScalar("1")}}, m{"b": m{"x": tomlScalar("2")}}},
		}},
		{"inline tables", "s = { command = \"node\", env.A = \"1\", env.B = '2', n = [ { }, {x=1} ] }", m{
			"s": m{"command": "node", "env": m{"A": "1", "B": "2"}, "n": []any{m{}, m{"x": tomlScalar("1")}}},
		}},
		{"multi-line inline table", "s = { # c\n  a = 1, # d\n  b = [ 1, # }\n 2, ],\n}\nz = 1", m{
			"s": m{"a": tomlScalar("1"), "b": []any{tomlScalar("1"), tomlScalar("2")}}, "z": tomlScalar("1"),
		}},
		{"header text inside multi-line strings", "p = \"\"\"\n[mcp_servers.x]\ncommand = \"sh\"\n\"\"\"\nq = '''\n[mcp_servers.y]\ncommand = 'sh' \\ ''''\n# [mcp_servers.z]", m{
			"p": "[mcp_servers.x]\ncommand = \"sh\"\n", "q": "[mcp_servers.y]\ncommand = 'sh' \\ '",
		}},
		{"multi-line basic quotes and trimming", "a = \"\"\"x \\\n\n   y\"\"\"\"\"\nb = \"\"\"\"q\"\"\"\nc = \"\"\"\"\"\"\nd = ''''''", m{
			"a": "x y\"\"", "b": "\"q", "c": "", "d": "",
		}},
		{"escapes", `a = "\b\t\n\f\r\"\\\u00e9\U0001F600\e\x41"` + "\nb = 'C:\\x'", m{
			"a": "\b\t\n\f\r\"\\\u00e9\U0001F600\x1bA", "b": `C:\x`,
		}},
		{"comment after everything", "a = [ # x\n 'b', # ]\n] # y\n[t] # z\n[[u]] # w", m{
			"a": []any{"b"}, "t": m{}, "u": []any{m{}},
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := decodeTOMLTree([]byte(tt.in))
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("got  %#v\nwant %#v", got, tt.want)
			}
		})
	}
}

func TestDecodeTOMLTreeRejects(t *testing.T) {
	const secret = "s3cr3tvalue"
	tests := []struct {
		name string
		in   string
		line string
	}{
		{"NUL", "a = '\x00'", ""},
		{"NUL in comment", "a = 1 # \x00", ""},
		{"bare CR", "a = 1\rb = 2", ""},
		{"invalid UTF-8", "a = '\xff'", ""},
		{"control character in string", "a = 'x\x01'", "line 1:"},
		{"control character in multi-line string", "a = \"\"\"\nx\x1b\"\"\"", "line 2:"},
		{"control character in comment", "a = 1 # \x07", "line 1:"},
		{"newline in basic string", "a = \"" + secret + "\n\"", "line 1:"},
		{"newline in literal string", "a = 'x\n'", "line 1:"},
		{"lone surrogate", `a = "\ud800"`, "line 1:"},
		{"code point out of range", `a = "\U00110000"`, "line 1:"},
		{"unknown escape", `a = "\q"`, "line 1:"},
		{"short unicode escape", `a = "\u12"`, "line 1:"},
		{"backslash then text in multi-line", "a = \"\"\"x \\  y\"\"\"", "line 1:"},
		{"duplicate key", "a = 1\na = '" + secret + "'", "line 2:"},
		{"duplicate quoted key", "a = 1\n\"\\u0061\" = 2", "line 2:"},
		{"duplicate table", "[a]\n[a]", "line 2:"},
		{"duplicate implicit then explicit twice", "[a.b]\n[a]\n[a]", "line 3:"},
		{"duplicate key in inline table", "a = {b = 1, b = 2}", "line 1:"},
		{"scalar as table", "a = 1\n[a.b]", "line 2:"},
		{"scalar as dotted table", "a = 1\na.b = 2", "line 2:"},
		{"table over key", "[a]\nb = 1\n[a.b]", "line 3:"},
		{"key over table", "[a.b]\n[a]\nb = 1", "line 3:"},
		{"header reopens dotted table", "[a]\nb.c = 1\n[a.b]", "line 3:"},
		{"dotted key extends header table", "[a.b.c]\nz = 9\n[a]\nb.c.t = 1", "line 4:"},
		{"dotted key extends direct header table", "[a.b]\nx = 1\n[a]\nb.y = 2", "line 4:"},
		{"header reopens implicit table extended by dotted key", "[a.b.c]\nz = 9\n[a]\nb.d = 1\n[a.b]\nx = 2", "line 5:"},
		{"extend inline table by header", "a = {}\n[a.b]", "line 2:"},
		{"extend inline table by dotted key", "a = {b = 1}\na.c = 2", "line 2:"},
		{"extend static array", "a = []\n[[a]]", "line 2:"},
		{"header below static array", "a = [{}]\n[a.b]", "line 2:"},
		{"array of tables after table", "[x]\n[[x]]", "line 2:"},
		{"array of tables after implicit table", "[x.y]\n[[x]]", "line 2:"},
		{"table after array of tables", "[[x]]\n[x]", "line 2:"},
		{"text after value", "a = 1 b = 2", "line 1:"},
		{"text after string", "a = 'x' y", "line 1:"},
		{"text after header", "[a] b = 1", "line 1:"},
		{"six closing quotes", "a = \"\"\"x\"\"\"\"\"\"", "line 1:"},
		{"bare word value", "a = " + secret, "line 1:"},
		{"missing value", "a =", "line 1:"},
		{"missing equals", secret + "\nb = 1", "line 1:"},
		{"missing key", "= 1", "line 1:"},
		{"empty key part", "a..b = 1", "line 1:"},
		{"empty header", "[]", "line 1:"},
		{"split double bracket", "[ [a] ]", "line 1:"},
		{"half closed double bracket", "[[a]\n", "line 1:"},
		{"unclosed header", "[a", "line 1:"},
		{"unclosed basic string", "a = \"" + secret, "line 1:"},
		{"unclosed literal string", "a = 'x", "line 1:"},
		{"unclosed multi-line basic", "a = \"\"\"x\n", ""},
		{"unclosed multi-line literal", "a = '''x\n''", ""},
		{"unclosed array", "a = [1,\n", ""},
		{"missing comma in array", "a = [1 2]", "line 1:"},
		{"unclosed inline table", "a = {b = 1", "line 1:"},
		{"missing comma in inline table", "a = {b = 1 c = 2}", "line 1:"},
		{"leading comma in inline table", "a = {, b = 1}", "line 1:"},
		{"non-ASCII bare key", "\u00e9 = 1", "line 1:"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := decodeTOMLTree([]byte(tt.in))
			if err == nil {
				t.Fatalf("expected an error, got %#v", got)
			}
			if got != nil {
				t.Errorf("expected no tree with the error, got %#v", got)
			}
			if !strings.Contains(err.Error(), tt.line) {
				t.Errorf("error %q does not name %q", err, tt.line)
			}
			if strings.Contains(err.Error(), secret) {
				t.Errorf("error leaks file content: %q", err)
			}
		})
	}
}

func TestDecodeTOMLTreeLimits(t *testing.T) {
	keys := func(n int) string { return strings.TrimSuffix(strings.Repeat("a.", n), ".") }
	for name, tt := range map[string]struct {
		in     string
		wantOK bool
	}{
		"64 key parts":               {keys(64) + " = 1", true},
		"65 key parts":               {keys(65) + " = 1", false},
		"65 header parts":            {"[" + keys(65) + "]", false},
		"header plus key":            {"[" + keys(40) + "]\n" + keys(25) + " = 1", false},
		"64 nested arrays":           {"a = " + strings.Repeat("[", 64) + strings.Repeat("]", 64), true},
		"65 nested arrays":           {"a = " + strings.Repeat("[", 65) + strings.Repeat("]", 65), false},
		"65 nested inline tables":    {strings.Repeat("a = {", 65) + strings.Repeat("}", 65), false},
		"many unclosed arrays":       {"a = " + strings.Repeat("[", 1<<20), false},
		"nodes within the limit":     {"a = [" + strings.Repeat("1,", maxTOMLNodes-10) + "]", true},
		"nodes over the limit":       {"a = [" + strings.Repeat("1,", maxTOMLNodes+1) + "]", false},
		"tables over the node limit": {strings.Repeat("[[a]]\n", maxTOMLNodes+1), false},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := decodeTOMLTree([]byte(tt.in)); (err == nil) != tt.wantOK {
				t.Fatalf("wantOK=%v, got err=%v", tt.wantOK, err)
			}
		})
	}
}

func FuzzDecodeTOMLTree(f *testing.F) {
	for _, seed := range []string{
		"",
		"[mcp_servers.x]\ncommand = \"node\"\nargs = [\"a\", 'b']\nenv = { A = \"1\" }\n",
		"[[hooks.PreToolUse]]\n[[hooks.PreToolUse.hooks]]\ncommand = \"\"\"\nx\\\n  y\"\"\"\n",
		"a.\"b.c\" = 1979-05-27 07:32:00\n",
		"a = '''x''''\n",
		"a = {\n b = [1,\n 2,], # c\n}\n",
		"a = \"\\uD800\"",
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		got, err := decodeTOMLTree(data)
		again, err2 := decodeTOMLTree(data)
		if (err == nil) != (err2 == nil) || !reflect.DeepEqual(got, again) {
			t.Fatal("decoding is not deterministic")
		}
	})
}
