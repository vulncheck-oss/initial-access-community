package main

import (
	"bytes"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// targetDockerReadme is a two-artifact entry: Acme Widget at the entry root and Globex Gadget in the
// gadget sub-package. Nothing but the targetDocker flags differ between the test cases.
func targetDockerReadme(widgetDocker, gadgetDocker string) string {
	return `---
cve: CVE-0000-0010
artifacts:
  - vendor: Acme
    product:
      - Widget
    dateAdded: "2026-01-01"
    artifactName: Acme Widget Command Injection
    targetService: HTTP
    targetEncryptedComms: "no"
    targetDocker: ` + widgetDocker + `
    mitreAttackTechniques:
      - T1190
  - vendor: Globex
    product:
      - Gadget
    dateAdded: "2026-01-01"
    artifactName: Globex Gadget Command Injection
    targetService: HTTP
    targetEncryptedComms: "no"
    targetDocker: ` + gadgetDocker + `
    mitreAttackTechniques:
      - T1190
---

# Test fixture for the per-artifact targetDocker check.
`
}

// targetDockerEntry writes cve-0000-0010 with the given README and a target-cve-0000-0010 directory
// in each listed package ("" is the entry root) and returns the feed directory.
func targetDockerEntry(t *testing.T, readme string, pkgs ...string) string {
	t.Helper()
	dir := t.TempDir()
	root := filepath.Join(dir, "cve-0000-0010")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "README.md"), []byte(readme), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, pkg := range pkgs {
		target := filepath.Join(root, pkg, "target-cve-0000-0010")
		if err := os.MkdirAll(target, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(target, "README.md"), []byte("# target\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	return dir
}

func lintFrontmatterLog(t *testing.T, dir, entryID string) (int, string) {
	t.Helper()
	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	failed := lintEntryFrontmatter(dir, entryID)
	log.SetOutput(prev)

	return failed, buf.String()
}

func Test_checkTargetDocker(t *testing.T) {
	tests := []struct {
		name         string
		widget       string
		gadget       string
		pkgs         []string
		wantFailures int
		wantLog      string
	}{
		{"sub-package target, owner true, sibling false", "false", "true", []string{"gadget"}, 0, ""},
		{"no target, both false", "false", "false", nil, 0, ""},
		{"sub-package target, owner false", "false", "false", []string{"gadget"}, 1, "has docker marked as false but `cve-0000-0010/gadget/target-cve-0000-0010` was found"},
		{"owner true but no target anywhere", "false", "true", nil, 1, "has docker marked as true but `cve-0000-0010/target-cve-0000-0010` was not found"},
		{"root target, sibling false", "true", "false", []string{""}, 1, "has docker marked as false but `cve-0000-0010/target-cve-0000-0010` was found"},
		{"root target, both true", "true", "true", []string{""}, 0, ""},
		{"unattributable sub-package target, both false", "false", "false", []string{"lab"}, 0, ""},
		{"two sub-package targets, each owner true", "true", "true", []string{"widget", "gadget"}, 0, ""},
		{"two sub-package targets, one owner false", "false", "true", []string{"widget", "gadget"}, 1, "has docker marked as false but `cve-0000-0010/widget/target-cve-0000-0010` was found"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := targetDockerEntry(t, targetDockerReadme(tc.widget, tc.gadget), tc.pkgs...)
			failed, out := lintFrontmatterLog(t, dir, "cve-0000-0010")
			if failed != tc.wantFailures {
				t.Errorf("lintEntryFrontmatter = %d failures, want %d\n%s", failed, tc.wantFailures, out)
			}
			if tc.wantLog != "" && !strings.Contains(out, tc.wantLog) {
				t.Errorf("log does not contain %q:\n%s", tc.wantLog, out)
			}
		})
	}
}

// A single-artifact entry keeps the entry-wide behaviour: any target directory, in any package, belongs
// to its only artifact.
func Test_checkTargetDocker_singleArtifact(t *testing.T) {
	readme := strings.Replace(targetDockerReadme("false", "false"), `  - vendor: Globex
    product:
      - Gadget
    dateAdded: "2026-01-01"
    artifactName: Globex Gadget Command Injection
    targetService: HTTP
    targetEncryptedComms: "no"
    targetDocker: false
    mitreAttackTechniques:
      - T1190
`, "", 1)
	for _, pkg := range []string{"", "gadget"} {
		dir := targetDockerEntry(t, readme, pkg)
		if failed, out := lintFrontmatterLog(t, dir, "cve-0000-0010"); failed != 1 || !strings.Contains(out, "has docker marked as false") {
			t.Errorf("package %q: %d failures, want 1\n%s", pkg, failed, out)
		}
	}
}

func Test_targetOwnedBy(t *testing.T) {
	entry := Entry{CVE: "CVE-2026-114938", Artifacts: []Artifact{
		{Vendor: "Oracle", Product: []string{"OpenJDK"}},
		{Vendor: "CrushFTP", Product: []string{"CrushFTP"}},
		{Vendor: "Apache", Product: []string{"OFBiz"}},
	}}
	tests := []struct {
		artifact int
		pkg      string
		want     bool
	}{
		{0, "", true},
		{1, "crushftp", true},
		{0, "crushftp", false},
		{2, "ofbiz", true},
		{2, "apache-ofbiz", true},
		{1, "ofbiz", false},
		{1, "lab", false},
	}
	for _, tc := range tests {
		if got := targetOwnedBy(entry, entry.Artifacts[tc.artifact], tc.pkg); got != tc.want {
			t.Errorf("targetOwnedBy(%s, %q) = %v, want %v", entry.Artifacts[tc.artifact].Vendor, tc.pkg, got, tc.want)
		}
	}
}

// lintDocker reads the compose file of every target-<cve> directory, the entry root's and each module
// subfolder's (PR 7720: opensourcepos/target-cve-2026-142150 named an image that did not exist, and only
// the root compose was read). A compose with no vulncheck image fails twice: the service and the file.
func Test_lintDocker_moduleSubfolders(t *testing.T) {
	const good = "services:\n  web:\n    image: vulncheck/widget:1.0\n    ports:\n      - \"80:80\"\n    restart: unless-stopped\n"
	const bad = "services:\n  web:\n    image: example/gadget:1.0\n    ports:\n      - \"80:80\"\n    restart: unless-stopped\n"
	prev := flagOffline
	flagOffline = true
	t.Cleanup(func() { flagOffline = prev })
	tests := []struct {
		name         string
		composes     map[string]string // package ("" is the entry root) -> compose text
		wantFailures int
		wantLog      string
	}{
		{"root only", map[string]string{"": good}, 0, ""},
		{"module subfolder, bad image", map[string]string{"": good, "gadget": bad}, 2, "gadget/target-cve-0000-0010/docker-compose.yml"},
		{"modules only, one bad", map[string]string{"widget": good, "gadget": bad}, 2, "gadget/target-cve-0000-0010/docker-compose.yml"},
		{"nested module, bad image", map[string]string{"a/gadget": bad}, 2, "a/gadget/target-cve-0000-0010/docker-compose.yml"},
		{"modules only, both good", map[string]string{"widget": good, "gadget": good}, 0, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var pkgs []string
			for pkg := range tc.composes {
				pkgs = append(pkgs, pkg)
			}
			dir := targetDockerEntry(t, targetDockerReadme("true", "true"), pkgs...)
			for pkg, text := range tc.composes {
				path := filepath.Join(dir, "cve-0000-0010", pkg, "target-cve-0000-0010", "docker-compose.yml")
				if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if got := len(entryComposeFiles(dir, "cve-0000-0010")); got != len(tc.composes) {
				t.Errorf("entryComposeFiles found %d compose files, want %d", got, len(tc.composes))
			}
			var buf bytes.Buffer
			log.SetOutput(&buf)
			failed := lintDocker(dir, "cve-0000-0010")
			log.SetOutput(os.Stderr)
			if failed != tc.wantFailures {
				t.Errorf("lintDocker = %d failures, want %d\n%s", failed, tc.wantFailures, buf.String())
			}
			if tc.wantLog != "" && !strings.Contains(buf.String(), tc.wantLog) {
				t.Errorf("log does not contain %q:\n%s", tc.wantLog, buf.String())
			}
		})
	}
}
