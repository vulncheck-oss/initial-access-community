package main

import (
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
)

func TestLintStyle(t *testing.T) {
	// body is inserted before main in the exploit source.
	withCode := func(body string) func(map[string]string) {
		return func(f map[string]string) {
			f[testEntry+".go"] = strings.Replace(f[testEntry+".go"], "func main() {", body+"\n\nfunc main() {", 1)
		}
	}
	replace := func(file, old, new string) func(map[string]string) {
		return func(f map[string]string) {
			if !strings.Contains(f[file], old) {
				panic("fixture does not contain " + old)
			}
			f[file] = strings.Replace(f[file], old, new, 1)
		}
	}

	tests := []struct {
		name   string
		change func(files map[string]string)
		want   []string
	}{
		{"clean source", func(map[string]string) {}, nil},
		{"status code literals", withCode("func check(resp *http.Response) bool {\n\treturn resp.StatusCode != 200 || 404 == resp.StatusCode\n}"),
			[]string{RuleStatusCodeLiteral, RuleStatusCodeLiteral}},
		{"status code constant and other integers", withCode("func check(resp *http.Response, code int) bool {\n\treturn resp.StatusCode == http.StatusOK && code != 0 && len(x) == 200\n}"), nil},
		{"status code in a comment", withCode("// resp.StatusCode == 200 is the success case\nvar x = 1 /* resp.StatusCode != 404 */"), nil},
		{"encoding/binary import", replace(testEntry+".go", "import (\n", "import (\n\t\"encoding/binary\"\n"), []string{RuleEncodingBinary}},
		{"base64 encoding", withCode("func enc(b []byte) string {\n\treturn base64.StdEncoding.EncodeToString(b)\n}"), []string{RuleBase64Encode}},
		{"base64 decoding", withCode("func dec(s string) []byte {\n\tb, _ := base64.StdEncoding.DecodeString(s)\n\n\treturn b\n}"), nil},
		{"header loop", withCode("func set(req *http.Request, headers map[string]string) {\n\tfor k, v := range headers {\n\t\treq.Header.Set(k, v)\n\t}\n}"), []string{RuleHeaderLoop}},
		{"loop that sets something else", withCode("func set(req *http.Request, headers map[string]string) {\n\tfor k, v := range headers {\n\t\treq.Header.Set(v, k)\n\t}\n}"), nil},
		{"helper returns an error", withCode("func fetch(url string) (string, error) {\n\treturn \"\", nil\n}\n\nfunc run() error {\n\treturn nil\n}"),
			[]string{RuleErrorReturn, RuleErrorReturn}},
		{"interface method returns an error", withCode("func (w writer) Write(p []byte) (int, error) {\n\treturn len(p), nil\n}\n\nfunc fetch(url string) (string, bool) {\n\treturn \"\", true\n}"), nil},
		{"visible output in CheckVersion", replace(testEntry+".go", "\tif conf.Rport == 0 {", "\toutput.PrintStatus(\"checking\")\n\toutput.PrintfSuccess(\"found %s\", \"x\")\n\toutput.PrintDebug(\"fine\")\n\tif conf.Rport == 0 {"),
			[]string{RuleQuietScan, RuleQuietScan}},
		{"visible output elsewhere", withCode("func (sploit AcmeWidget) RunExploit(conf *config.Config) bool {\n\toutput.PrintStatus(\"sending\")\n\n\treturn true\n}"), nil},
		{"contraction in a comment", withCode("// this doesnt work on version 2\nvar x = 1"), []string{RuleCommentContraction}},
		{"flag description in lower case", replace(testEntry+".go", `"The path of the widget")`, `"the path of the widget")`), []string{RuleFlagDescription}},
		{"readme bullet in lower case", replace("README.md", "* `-path` - The path of the widget", "* `-path` - the path of the widget"), []string{RuleFlagDescription}},
		{"flag not documented", replace(testEntry+".go", `conf.CreateStringVarFlag("path"`, "conf.CreateIntFlag(\"retries\", 3, \"The number of retries\")\n\tconf.CreateStringVarFlag(\"path\""), []string{RuleFlagDocumented}},
		{"no custom flags section", replace("README.md", "## Custom Flags\n\n* `-path` - The path of the widget\n\n", ""), []string{RuleFlagDocumented}},
		{"no exploit source", func(f map[string]string) { delete(f, testEntry+".go") }, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			files := readmeEntry()
			tt.change(files)
			_, got := runStage(t, lintStyle, writeEntry(t, testEntry, files), testEntry)
			want := slices.Clone(tt.want)
			sort.Strings(want)
			if !slices.Equal(got, want) {
				t.Errorf("got %v, want %v", got, want)
			}
		})
	}
}

func TestScanGoSource(t *testing.T) {
	code := "a := \"http://x\" // comment with \"quote\"\n/* block\n{ */ b := `raw // {\n}` + '{'\n"
	stripped, masked := scanGoSource(code)
	wantStripped := "a := \"http://x\" \n\n b := `raw // {\n}` + '{'\n"
	if stripped != wantStripped {
		t.Errorf("stripped:\n%q\nwant:\n%q", stripped, wantStripped)
	}
	if len(masked) != len(code) || strings.ContainsAny(masked, "{}\"`'/") {
		t.Errorf("masked keeps literal or comment text: %q", masked)
	}
	if strings.Count(masked, "\n") != strings.Count(code, "\n") || strings.Count(stripped, "\n") != strings.Count(code, "\n") {
		t.Error("a view lost a newline")
	}
}

// A brace in a raw string must not run the body of a function into the next one.
func TestFuncBody(t *testing.T) {
	code := "func (s S) CheckVersion(c *config.Config) exploit.VersionCheckType {\n\tok := strings.Contains(body, `merge({`)\n\tif ok {\n\t\treturn exploit.Vulnerable\n\t}\n\n\treturn exploit.Unknown\n}\n\nfunc (s S) RunExploit(c *config.Config) bool {\n\toutput.PrintStatus(\"x\")\n\n\treturn true\n}\n"
	_, masked := scanGoSource(code)
	body, _, ok := funcBody(masked, "CheckVersion")
	if !ok || strings.Contains(body, "RunExploit") || !strings.Contains(body, "exploit.Unknown") {
		t.Errorf("ok=%t body=%q", ok, body)
	}
	if _, _, ok := funcBody(masked, "ValidateTarget"); ok {
		t.Error("found a function that is not in the source")
	}
}

func TestDeclaredFlags(t *testing.T) {
	code := `conf.CreateStringFlag("command", "id", "The command to run")
	conf.CreateStringVarFlag(&path, "path", "/",
		"The path of the widget")
	conf.CreateBoolFlag("x", false, "")
	other.Create("a", "b")
`
	got := declaredFlags(code)
	want := []customFlag{{"command", "The command to run"}, {"path", "The path of the widget"}, {"x", ""}}
	if !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestLintGoModContent(t *testing.T) {
	const mod = "module github.com/vulncheck-oss/initial-access-community/feed/%s\n\ngo 1.25\n\nrequire github.com/vulncheck-oss/go-exploit %s\n"
	write := func(t *testing.T, dir, entry, content string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Join(dir, entry), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, entry, "go.mod"), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	tests := []struct {
		name string
		mod  string
		want []string
	}{
		{"at the baseline", strings.NewReplacer("%s", "v1.60.0").Replace(mod), nil},
		{"ahead of the feed", strings.NewReplacer("%s", "v1.61.2").Replace(mod), nil},
		{"behind the feed", strings.NewReplacer("%s", "v1.9.10").Replace(mod), []string{RuleGoModBaseline}},
		{"replace directive", strings.NewReplacer("%s", "v1.60.0").Replace(mod) + "\nreplace github.com/vulncheck-oss/go-exploit => ../../../go-exploit\n", []string{RuleGoModReplace}},
		{"no go-exploit", "module x\n\ngo 1.25\n", []string{RuleGoModGoExploit}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := writeEntry(t, testEntry, map[string]string{testEntry + ".go": "package main\n"})
			write(t, dir, testEntry, tt.mod)
			write(t, dir, "cve-0000-0001", strings.NewReplacer("%s", "v1.60.0").Replace(mod))
			write(t, dir, "cve-0000-0002", strings.NewReplacer("%s", "v1.52.3").Replace(mod))
			_, got := runStage(t, lintGoModContent, dir, testEntry)
			if !slices.Equal(got, tt.want) {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}
