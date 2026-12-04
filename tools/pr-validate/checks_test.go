package main

import (
	"bytes"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"testing"
)

// writeEntry creates a feed in a temporary directory with one entry made of files (path below
// the entry directory to content) and returns the feed directory.
func writeEntry(t *testing.T, entryID string, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		path := filepath.Join(dir, entryID, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	return dir
}

var findingRuleRe = regexp.MustCompile(`ERROR: .* \[([a-z0-9-]+)\]\n`)

// runStage runs one stage on an entry and returns its failure count with the check ids of the
// errors it logged, sorted.
func runStage(t *testing.T, stage func(dir, entryID string) int, dir, entryID string) (int, []string) {
	t.Helper()
	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	failed := stage(dir, entryID)
	log.SetOutput(prev)

	var rules []string
	for _, m := range findingRuleRe.FindAllStringSubmatch(buf.String(), -1) {
		rules = append(rules, m[1])
	}
	sort.Strings(rules)
	if failed != len(rules) {
		t.Errorf("the stage returned %d failures but logged %d errors:\n%s", failed, len(rules), buf.String())
	}

	return failed, rules
}

const (
	testEntry  = "cve-0000-0009"
	testReadme = "---\ncve: CVE-0000-0009\nartifacts:\n  - vendor: Acme\n    product: [Widget]\n---\n\n# CVE-0000-0009 - Acme Widget\n"
)

// exploitEntry is a complete exploit entry that passes the structure and hygiene stages.
func exploitEntry() map[string]string {
	return map[string]string{
		"README.md":                                   testReadme,
		testEntry + ".go":                             "package main\n",
		"reverse_shell.go":                            "package main\n",
		"Dockerfile":                                  "FROM scratch\nRUN sed -i 's|/var/lib/mysql|/data|g' /etc/my.cnf\n",
		"Makefile":                                    "all:\n\tgo build\n",
		"go.mod":                                      "module github.com/vulncheck-oss/initial-access-community/feed/" + testEntry + "\n",
		"go.sum":                                      "",
		testEntry + ".suricata.rule":                  "alert http any any -> any any (msg:\"x\"; sid:1; rev:1;)\n",
		testEntry + ".snort.rule":                     "alert tcp any any -> any any (msg:\"x\"; sid:1; rev:1;)\n",
		testEntry + ".yara":                           "rule x {\n  meta:\n    file = \"var/log/syslog\"\n  condition:\n    true\n}\n",
		"var/log/syslog":                              "Jan  1 00:00:00 host app: line\n",
		"00-exploited-unencrypted.pcap":               "x",
		"01-exploited-unencrypted.pcap":               "x",
		"00-exploited-encrypted.pcap":                 "x",
		"00-exploit-attempt-unencrypted.pcapng":       "x",
		"target-" + testEntry + "/README.md":          "# Target\n\n```\ndocker compose up -d\n```\n",
		"target-" + testEntry + "/docker-compose.yml": "services:\n  web:\n    image: registry.example:5000/vulncheck/widget:1.2.3\n  db:\n    image: mysql@sha256:abc\n",
	}
}

func TestLintStructure(t *testing.T) {
	pointer := "---\ncve: CVE-0000-0009\nartifacts:\n  - vendor: Acme\n    product: [Widget]\n    chain: [\"CVE-0000-0009\", \"CVE-0000-0010\"]\n---\n"
	tests := []struct {
		name   string
		change func(files map[string]string)
		want   []string
	}{
		{"complete exploit entry", func(map[string]string) {}, nil},
		{"missing build files", func(f map[string]string) {
			delete(f, "Dockerfile")
			delete(f, "go.sum")
		}, []string{RuleRequiredFile, RuleRequiredFile}},
		{"second go file", func(f map[string]string) { f["helpers.go"] = "package main\n" }, []string{RuleSingleGoFile}},
		{"rule files named after another entry", func(f map[string]string) {
			f["cve-0000-0001.snort.rule"] = f[testEntry+".snort.rule"]
			delete(f, testEntry+".snort.rule")
		}, []string{RuleFileName}},
		{"yara without scan target", func(f map[string]string) {
			f[testEntry+".yara"] = "rule x {\n  condition:\n    true\n}\n"
		}, []string{RuleYaraScanTarget}},
		{"yara scan target on the host needs no capture", func(f map[string]string) {
			f[testEntry+".yara"] = "rule x {\n  meta:\n    file = \"/var/log/syslog\"\n  condition:\n    true\n}\n"
			delete(f, "var/log/syslog")
		}, nil},
		{"yara syslog capture not shipped", func(f map[string]string) { delete(f, "var/log/syslog") }, []string{RuleYaraScanTarget}},
		{"target directory named after another entry", func(f map[string]string) {
			f["target-cve-0000-0001/README.md"] = "x\n"
			delete(f, "target-"+testEntry+"/README.md")
			delete(f, "target-"+testEntry+"/docker-compose.yml")
		}, []string{RuleTargetDir}},
		{"target directory without readme", func(f map[string]string) {
			delete(f, "target-"+testEntry+"/README.md")
		}, []string{RuleTargetDir}},
		{"target readme enters its own directory", func(f map[string]string) {
			f["target-"+testEntry+"/README.md"] = "```\ncd target-" + testEntry + "\ndocker compose up -d\n```\n"
		}, []string{RuleTargetReadme}},
		{"compose build without build section", func(f map[string]string) {
			f["target-"+testEntry+"/README.md"] = "```\ndocker compose build --build-arg V=1\n```\n"
		}, []string{RuleTargetReadme}},
		{"compose build with build section", func(f map[string]string) {
			f["target-"+testEntry+"/README.md"] = "```\ndocker compose build\n```\n"
			f["target-"+testEntry+"/docker-compose.yml"] = "services:\n  web:\n    image: vulncheck/widget:1.2.3\n    build: .\n"
		}, nil},
		{"latest and untagged images", func(f map[string]string) {
			f["target-"+testEntry+"/docker-compose.yml"] = "services:\n  a:\n    image: ubuntu:latest\n  b:\n    image: registry.example:5000/postgres\n  c:\n    build: .\n"
		}, []string{RuleComposeImageTag, RuleComposeImageTag}},
		{"capture name", func(f map[string]string) { f["capture.pcap"] = "x" }, []string{RulePcapName}},
		{"capture index gap", func(f map[string]string) {
			f["02-exploited-encrypted.pcap"] = "x"
		}, []string{RulePcapName}},
		{"no exploit and no detection", func(f map[string]string) {
			for name := range f {
				if name != "README.md" {
					delete(f, name)
				}
			}
		}, []string{RuleDetectionAsset}},
		{"pointer entry", func(f map[string]string) {
			for name := range f {
				delete(f, name)
			}
			f["README.md"] = pointer
		}, nil},
		{"signature only entry", func(f map[string]string) {
			for name := range f {
				delete(f, name)
			}
			f["README.md"] = testReadme
			f[testEntry+".suricata.rule"] = "alert http any any -> any any (msg:\"x\"; sid:1; rev:1;)\n"
		}, nil},
		{"exploit in sub-packages", func(f map[string]string) {
			for name := range f {
				delete(f, name)
			}
			f["README.md"] = testReadme
			f["linux/"+testEntry+".go"] = "package main\n"
		}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			files := exploitEntry()
			tt.change(files)
			_, got := runStage(t, lintStructure, writeEntry(t, testEntry, files), testEntry)
			want := slices.Clone(tt.want)
			sort.Strings(want)
			if !slices.Equal(got, want) {
				t.Errorf("got %v, want %v", got, want)
			}
		})
	}
}

func TestLintHygiene(t *testing.T) {
	tests := []struct {
		name   string
		change func(files map[string]string)
		want   []string
	}{
		{"clean entry", func(map[string]string) {}, nil},
		{"compiled binary and build directory", func(f map[string]string) {
			f[testEntry] = "\x7fELF"
			f["build/"+testEntry+"_linux-amd64"] = "\x7fELF"
		}, []string{RuleStaleFile, RuleStaleFile}},
		{"scratch files", func(f map[string]string) {
			f["suricata.results.txt"] = "ok\n"
			f["capture_exploit.py"] = "pass\n"
			f["test_exploit.py"] = "pass\n"
		}, []string{RuleStaleFile, RuleStaleFile, RuleStaleFile}},
		{"trailing whitespace", func(f map[string]string) {
			f["README.md"] += "a line that ends in a run     \nand one with two spaces  \n"
		}, []string{RuleTrailingWhitespace}},
		{"no final newline", func(f map[string]string) {
			f["Makefile"] = "all:\n\tgo build"
			f["target-"+testEntry+"/docker-compose.yml"] = "services: {}"
		}, []string{RuleFinalNewline, RuleFinalNewline}},
		{"empty file needs no newline", func(f map[string]string) { f["go.sum"] = "" }, nil},
		{"em dash and arrow", func(f map[string]string) {
			f[testEntry+".go"] = "package main\n\n// step one \u2192 step two \u2014 done\n"
			f["README.md"] += "An em dash \u2014 here.\n"
		}, []string{RuleAIGlyph, RuleAIGlyph}},
		{"glyph in a hidden or build directory", func(f map[string]string) {
			f[".cache/notes.md"] = "a \u2014 b\n"
			f["vendor/x/x.go"] = "// a \u2014 b\n"
		}, nil},
		{"binary file is not text", func(f map[string]string) { f["payload.bin"] = "\xe2\x80\x94 no newline" }, nil},
		{"no-op sed", func(f map[string]string) {
			f["target-"+testEntry+"/Dockerfile"] = "FROM scratch\nRUN sed -i 's|/var/lib/mysql|/var/lib/mysql|g' /etc/my.cnf\n"
		}, []string{RuleDockerfileNoopSed}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			files := exploitEntry()
			tt.change(files)
			_, got := runStage(t, lintHygiene, writeEntry(t, testEntry, files), testEntry)
			want := slices.Clone(tt.want)
			sort.Strings(want)
			if !slices.Equal(got, want) {
				t.Errorf("got %v, want %v", got, want)
			}
		})
	}
}

// A symlink out of the entry is a shared file of the repository: its content is not this
// entry's to fix, so the hygiene stage does not read it.
func TestLintHygiene_SkipsSymlinks(t *testing.T) {
	dir := writeEntry(t, testEntry, exploitEntry())
	shared := filepath.Join(dir, "shared.go")
	if err := os.WriteFile(shared, []byte("// a \u2014 b"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, testEntry, "reverse_shell.go")
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(shared, link); err != nil {
		t.Fatal(err)
	}
	if _, got := runStage(t, lintHygiene, dir, testEntry); len(got) != 0 {
		t.Errorf("got %v, want no finding", got)
	}
}

func TestHygieneFindingLimit(t *testing.T) {
	files := exploitEntry()
	for range hygieneFindingLimit + 5 {
		files["README.md"] += "a \u2014 b\n"
	}
	failed, _ := runStage(t, lintHygiene, writeEntry(t, testEntry, files), testEntry)
	if failed != hygieneFindingLimit {
		t.Errorf("got %d findings, want the limit of %d", failed, hygieneFindingLimit)
	}
}

func TestNoopSed(t *testing.T) {
	tests := []struct {
		line string
		want bool
	}{
		{`sed -i 's|/var/lib/mysql|/var/lib/mysql|g' /etc/my.cnf`, true},
		{`sed -i 's/a/a/' f`, true},
		{`sed -i 's|/var/lib/mysql|/data|g' /etc/my.cnf`, false},
		{`sed -i 's/a/b/; s/c/c/' f`, true},
		{`sed -n '1p' /etc/hosts/hosts/x`, false},
		{`sed -i '/^$/d' f`, false},
	}
	for _, tt := range tests {
		if _, got := noopSed(tt.line); got != tt.want {
			t.Errorf("noopSed(%q) = %t, want %t", tt.line, got, tt.want)
		}
	}
}

func TestImageHasExactTag(t *testing.T) {
	for image, want := range map[string]bool{
		"vulncheck/widget:1.2.3":           true,
		"registry.example:5000/widget:1.2": true,
		"mysql@sha256:abc":                 true,
		"ubuntu:latest":                    false,
		"postgres":                         false,
		"registry.example:5000/postgres":   false,
	} {
		if got := imageHasExactTag(image); got != want {
			t.Errorf("imageHasExactTag(%q) = %t, want %t", image, got, want)
		}
	}
}

// An entry that was already in the feed at -base-ref predates the ported checks: its findings
// are warnings and do not fail the run.
func TestLegacyEntryFindingsAreWarnings(t *testing.T) {
	files := exploitEntry()
	delete(files, "Dockerfile")
	files["README.md"] += "An em dash \u2014 here.\n"
	dir := writeEntry(t, testEntry, files)

	prev := entryExistsAtBase
	t.Cleanup(func() { entryExistsAtBase = prev })
	entryExistsAtBase = func(string, string) bool { return true }

	for name, stage := range map[string]func(dir, entryID string) int{"structure": lintStructure, "hygiene": lintHygiene} {
		var buf bytes.Buffer
		out := log.Writer()
		log.SetOutput(&buf)
		failed := stage(dir, testEntry)
		log.SetOutput(out)
		if failed != 0 || bytes.Contains(buf.Bytes(), []byte("ERROR")) || !bytes.Contains(buf.Bytes(), []byte("WARN: CVE-0000-0009 - ")) {
			t.Errorf("%s: %d failures, log:\n%s", name, failed, buf.String())
		}
	}
}

// loadBaseFeed reads the entries of the feed at the ref and the ones whose README already has a
// goexploit block.
func TestLoadBaseFeed(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	dir := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null"}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	write := func(name, content string) {
		t.Helper()
		path := filepath.Join(dir, "feed", filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	const block = "---\ncve: CVE-0000-0001\nartifacts:\n  - vendor: Acme\n    goexploit:\n      cpe: []\n---\n"
	run("init", "-q")
	write("cve-0000-0001/README.md", block)
	write("cve-0000-0001/target-cve-0000-0001/README.md", "# Target\n")
	write("cve-0000-0002/README.md", "---\ncve: CVE-0000-0002\n---\n\nThe goexploit: word in prose.\n")
	write("other-detections/x.rule", "x\n")
	run("add", ".")
	run("commit", "-q", "-m", "base")
	// added by the PR, not at the ref
	write("cve-0000-0003/README.md", block)

	feedDir := filepath.Join(dir, "feed")
	ref, err := loadBaseRef(feedDir, "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	prev := ruleBaseRef
	t.Cleanup(func() { ruleBaseRef = prev; delete(baseFeeds, feedDir) })
	ruleBaseRef = ref

	for entry, want := range map[string][2]bool{
		"cve-0000-0001":        {true, true},
		"cve-0000-0002":        {true, false},
		"cve-0000-0003":        {false, false},
		"other-detections":     {false, false},
		"target-cve-0000-0001": {false, false},
	} {
		if got := [2]bool{entryExistsAtBase(feedDir, entry), goexploitBlockAtBase(feedDir, entry)}; got != want {
			t.Errorf("%s: exists and goexploit block at the ref = %v, want %v", entry, got, want)
		}
	}
}
