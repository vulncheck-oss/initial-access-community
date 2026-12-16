package main

import (
	"slices"
	"sort"
	"strings"
	"testing"
)

const goodSource = `package main

import (
	"github.com/vulncheck-oss/go-exploit"
	"github.com/vulncheck-oss/go-exploit/config"
)

type AcmeWidget struct{}

func (sploit AcmeWidget) CheckVersion(conf *config.Config) exploit.VersionCheckType {
	if conf.Rport == 0 {
		return exploit.Unknown
	}

	return exploit.Vulnerable
}

func main() {
	var path string
	conf := config.NewRemoteExploit(
		config.ImplementedFeatures{AssetDetection: true, VersionScanning: true, Exploitation: true},
		config.CodeExecution, []c2.Impl{c2.SSLShellServer}, "Acme", []string{"Widget"},
		[]string{"cpe:2.3:a:acme:widget"}, "CVE-0000-0009", "HTTP", 80)
	conf.CreateStringVarFlag("path", &path, "/", "The path of the widget")
	exploit.RunProgram(AcmeWidget{}, conf)
}
`

const goodReadme = `---
id: 11111111-2222-3333-4444-555555555555
cve: CVE-0000-0009
artifacts:
  - vendor: Acme
    product:
      - Widget
    dateAdded: "2026-01-02"
    related: []
    chain: []
    artifactName: Acme Widget login_link Unauthenticated Command Injection via the Login Link
    exploit: true
    versionScanner: true
    pcap: true
    sigmaRule: false
    suricataRule: true
    snortRule: true
    yara: false
    nmapScript: false
    targetService: HTTP
    targetEncryptedComms: either
    targetDocker: true
    mitreAttackTechniques:
      - T1190
---

# CVE-0000-0009 - Acme Widget login_link Unauthenticated Command Injection via the Login Link

A description.

## Notes

A note.

## Custom Flags

* ` + "`-path`" + ` - The path of the widget

## Exploiting Acme Widget

` + "```console" + `
# id
chocapikk@pwntoaster:~/feed/cve-0000-0009$ ./build/cve-0000-0009_linux-amd64 -e -rhost 10.0.0.2
` + "```" + `

## References

- https://example.com/advisory
`

// readmeEntry is an exploit entry whose README passes the README stage.
func readmeEntry() map[string]string {
	files := exploitEntry()
	files["README.md"] = goodReadme
	files[testEntry+".go"] = goodSource

	return files
}

func TestLintReadme(t *testing.T) {
	replace := func(file, old, new string) func(map[string]string) {
		return func(f map[string]string) {
			if !strings.Contains(f[file], old) {
				panic("fixture does not contain " + old)
			}
			f[file] = strings.Replace(f[file], old, new, 1)
		}
	}
	readme := func(old, new string) func(map[string]string) { return replace("README.md", old, new) }
	source := func(old, new string) func(map[string]string) { return replace(testEntry+".go", old, new) }

	tests := []struct {
		name   string
		change func(files map[string]string)
		want   []string
	}{
		{"complete readme", func(map[string]string) {}, nil},
		{"missing fields", func(f map[string]string) {
			readme("id: 11111111-2222-3333-4444-555555555555\n", "")(f)
			readme("    sigmaRule: false\n", "")(f)
		}, []string{RuleFrontmatterField, RuleFrontmatterField}},
		{"cve of another entry", readme("cve: CVE-0000-0009", "cve: CVE-0000-0001"), []string{RuleFrontmatterCVE}},
		{"artifact name in lower case", func(f map[string]string) {
			f["README.md"] = strings.ReplaceAll(f["README.md"], "Unauthenticated Command Injection", "unauthenticated command injection")
		}, []string{RuleArtifactTitleCase}},
		{"version scanner flag without scanner", source("if conf.Rport == 0 {\n\t\treturn exploit.Unknown\n\t}\n\n\treturn exploit.Vulnerable", "// not possible on this target\n\treturn exploit.NotImplemented"),
			[]string{RuleFrontmatterFlag}},
		{"version scanner not declared", readme("versionScanner: true", "versionScanner: false"), []string{RuleFrontmatterFlag, RuleReadmeSource}},
		{"either without encrypted capture", func(f map[string]string) { delete(f, "00-exploited-encrypted.pcap") }, []string{RuleEncryptedCommsPcap}},
		{"yes without encrypted capture", func(f map[string]string) {
			readme("targetEncryptedComms: either", "targetEncryptedComms: yes")(f)
			delete(f, "00-exploited-encrypted.pcap")
		}, []string{RuleEncryptedCommsPcap}},
		{"unknown encrypted comms value", readme("targetEncryptedComms: either", "targetEncryptedComms: maybe"), []string{RuleEncryptedCommsPcap}},
		{"date added is not a date", readme(`dateAdded: "2026-01-02"`, `dateAdded: "January 2"`), []string{RuleFrontmatterDate}},
		{"hand written goexploit block", readme("    mitreAttackTechniques:", "    goexploit:\n      cpe: [\"cpe:2.3:a:acme:widget\"]\n    mitreAttackTechniques:"), []string{RuleGoexploitBlock}},
		{"title with a colon", readme("# CVE-0000-0009 - Acme", "# CVE-0000-0009: Acme"), []string{RuleReadmeTitle}},
		{"extra section", readme("## References", "## Patch Analysis\n\ntext\n\n## References"), []string{RuleReadmeSection}},
		{"notes after references", readme("## References\n\n- https://example.com/advisory\n", "## References\n\n- https://example.com/advisory\n\n## Notes\n\nlate\n"), []string{RuleReadmeSection}},
		{"no usage section", func(f map[string]string) {
			f["README.md"] = f["README.md"][:strings.Index(f["README.md"], "## Exploiting")] + "## References\n\n- https://example.com/advisory\n"
		}, []string{RuleReadmeUsage}},
		{"missing custom flags section is left to the style stage", readme("## Custom Flags\n\n* `-path` - The path of the widget\n\n", ""), nil},
		{"either with pcapng captures", func(f map[string]string) {
			delete(f, "00-exploited-encrypted.pcap")
			f["00-exploited-encrypted.pcapng"] = "x"
		}, nil},
		{"yes with only an unencrypted pcapng", func(f map[string]string) {
			readme("targetEncryptedComms: either", "targetEncryptedComms: yes")(f)
			for name := range f {
				if strings.HasSuffix(name, ".pcap") || strings.HasSuffix(name, ".pcapng") {
					delete(f, name)
				}
			}
			f["00-exploited-unencrypted.pcapng"] = "x"
		}, []string{RuleEncryptedCommsPcap}},
		{"framework flag documented as custom", readme("* `-path` - The path of the widget", "* `-path` - The path of the widget\n* `-rhost` - The target"), []string{RuleCustomFlags}},
		{"module owns its command flag", func(f map[string]string) {
			readme("* `-path` - The path of the widget", "* `-path` - The path of the widget\n* `-command` - The command to run")(f)
			source(`conf.CreateStringVarFlag("path"`, "conf.CreateStringFlag(\"command\", \"id\", \"The command to run\")\n\tconf.CreateStringVarFlag(\"path\"")(f)
		}, nil},
		{"binary run outside build", readme("./build/cve-0000-0009_linux-amd64 -e", "./cve-0000-0009 -e"), []string{RuleReadmeBinaryPath}},
		{"source file is not a binary", readme("./build/cve-0000-0009_linux-amd64 -e", "go build ./cve-0000-0009.go && ./build/x -e"), nil},
		{"typos", readme("A description.", "The flag is flase, see ttps://example.com/x and https://example.com/y."), []string{RuleReadmeTypo, RuleReadmeTypo}},
		{"vendor not in the source", readme("vendor: Acme", "vendor: Acme Corp"), []string{RuleReadmeSource}},
		{"product not in the source", readme("      - Widget\n", "      - Widget\n      - Gadget\n"), []string{RuleReadmeSource}},
		{"exploitation flag differs", source("Exploitation: true", "Exploitation: false"), []string{RuleReadmeSource}},
		{"product without cpe", func(f map[string]string) {
			source(`[]string{"Widget"}`, `[]string{"Widget", "Gadget"}`)(f)
		}, []string{RuleCPEPerProduct}},
		{"chain member declares the module's version scanner", func(f map[string]string) {
			delete(f, testEntry+".go")
			f["README.md"] = f["README.md"][:strings.Index(f["README.md"], "## Notes")]
			readme("chain: []", `chain: ["CVE-0000-0001", "CVE-0000-0009"]`)(f)
		}, nil},
		{"chain module with a stub version scanner", func(f map[string]string) {
			readme("chain: []", `chain: ["CVE-0000-0001", "CVE-0000-0009"]`)(f)
			source("if conf.Rport == 0 {\n\t\treturn exploit.Unknown\n\t}\n\n\treturn exploit.Vulnerable", "return exploit.NotImplemented")(f)
		}, []string{RuleFrontmatterFlag}},
		{"version scanner without exploit outside a chain", func(f map[string]string) {
			delete(f, testEntry+".go")
			f["README.md"] = f["README.md"][:strings.Index(f["README.md"], "## Notes")]
		}, []string{RuleFrontmatterFlag}},
		{"readme of an entry without exploit", func(f map[string]string) {
			delete(f, testEntry+".go")
			f["README.md"] = f["README.md"][:strings.Index(f["README.md"], "## Notes")]
			readme("versionScanner: true", "versionScanner: false")(f)
		}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			files := readmeEntry()
			tt.change(files)
			_, got := runStage(t, lintReadme, writeEntry(t, testEntry, files), testEntry)
			want := slices.Clone(tt.want)
			sort.Strings(want)
			if !slices.Equal(got, want) {
				t.Errorf("got %v, want %v", got, want)
			}
		})
	}
}

// The goexploit block of a merged entry is the one CI generated: it is not a finding, not even
// a warning.
func TestGoexploitBlockAlreadyAtBase(t *testing.T) {
	files := readmeEntry()
	files["README.md"] = strings.Replace(files["README.md"], "    mitreAttackTechniques:", "    goexploit:\n      cpe: [\"cpe:2.3:a:acme:widget\"]\n    mitreAttackTechniques:", 1)
	dir := writeEntry(t, testEntry, files)

	prev := goexploitBlockAtBase
	t.Cleanup(func() { goexploitBlockAtBase = prev })
	goexploitBlockAtBase = func(string, string) bool { return true }

	if _, got := runStage(t, lintReadme, dir, testEntry); len(got) != 0 {
		t.Errorf("got %v, want no finding", got)
	}
}

func TestIsTitleCase(t *testing.T) {
	known := []string{"nginx", "phpBB"}
	for text, want := range map[string]bool{
		"Acme Widget Unauthenticated Command Injection":       true,
		"Acme Widget RCE via the Admin Panel":                 true,
		"nginx Rift Heap Overflow":                            true,
		"phpBB ucp.php mode=login_link Authentication Bypass": true,
		"LiteLLM 1.2.3 SQL Injection":                         true,
		"(Authenticated) Remote Code Execution":               true,
		"Acme widget Command Injection":                       false,
		"of Mice and Men":                                     false,
		"Acme httpd Authentication Bypass":                    false,
		"":                                                    true,
	} {
		if got := isTitleCase(text, known); got != want {
			t.Errorf("isTitleCase(%q) = %t, want %t", text, got, want)
		}
	}
}

func TestFenceMask(t *testing.T) {
	lines := strings.Split("a\n```console\n# prompt\n~~~\n```\n# heading\n````\n```\n# inside\n````\nend\n```go\nunclosed", "\n")
	want := []bool{false, true, true, true, true, false, true, true, true, true, false, true, true}
	if got := fenceMask(lines); !slices.Equal(got, want) {
		t.Errorf("got  %v\nwant %v", got, want)
	}
}

func TestInvokesBinary(t *testing.T) {
	for line, want := range map[string]bool{
		"$ ./cve-2026-1234 -e":             true,
		"$ ./cve-2026-1234_linux-amd64 -e": true,
		"$ go build ./cve-2026-1234.go":    false,
		"$ ./cve-2026-1234_linux-amd64.go": false,
		"$ ./cve-2026-1234_test":           false,
		"$ ls ./cve-2026-1234/":            true,
		"$ make":                           false,
	} {
		if got := invokesBinary(line); got != want {
			t.Errorf("invokesBinary(%q) = %t, want %t", line, got, want)
		}
	}
}

func TestCheckVersionImplemented(t *testing.T) {
	const decl = "func (s S) CheckVersion(conf *config.Config) exploit.VersionCheckType {\n"
	const rest = "}\n\nfunc (s S) RunExploit(conf *config.Config) bool {\n\treturn true\n}\n"
	for name, tt := range map[string]struct {
		body string
		want bool
	}{
		"stub":                         {"\treturn exploit.NotImplemented\n", false},
		"stub with a comment":          {"\t// the banner has no version\n\treturn exploit.NotImplemented\n", false},
		"stub with an alias":           {"\treturn goexploit.NotImplemented\n", false},
		"empty":                        {"", false},
		"implemented":                  {"\tif conf.Rport == 0 {\n\t\treturn exploit.Unknown\n\t}\n\n\treturn exploit.Vulnerable\n", true},
		"stub with a brace in comment": {"\treturn exploit.NotImplemented // the body ends with {\n", false},
		"brace in a string":            {"\tif strings.HasSuffix(banner, \"}\") {\n\t\treturn exploit.Vulnerable\n\t}\n\n\treturn exploit.Unknown\n", true},
	} {
		if got := checkVersionImplemented("package main\n\n" + decl + tt.body + rest); got != tt.want {
			t.Errorf("%s: got %t, want %t", name, got, tt.want)
		}
	}
	if checkVersionImplemented("package main\n") {
		t.Error("a source without CheckVersion has no version scanner")
	}
}
