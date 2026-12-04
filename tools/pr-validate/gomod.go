package main

import (
	"bufio"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// RuleGoModModule identifies go.mod module path findings.
const RuleGoModModule = "gomod-module"

// The three checks below are the go.mod part of the `code` group of validate_package. The build
// and the lint of that group are separate CI jobs.
const (
	// RuleGoModReplace identifies a replace directive.
	RuleGoModReplace = "vc-gomod-replace"
	// RuleGoModGoExploit identifies an exploit module that does not require go-exploit.
	RuleGoModGoExploit = "vc-gomod-go-exploit"
	// RuleGoModBaseline identifies a go-exploit version older than the newest of the feed.
	RuleGoModBaseline = "vc-gomod-baseline"
)

const goExploitModule = "github.com/vulncheck-oss/go-exploit"

var (
	goModReplaceRe     = regexp.MustCompile(`(?m)^\s*replace\s+`)
	goExploitVersionRe = regexp.MustCompile(regexp.QuoteMeta(goExploitModule) + `\s+v(\d+)\.(\d+)\.(\d+)`)
)

// goExploitVersion is the go-exploit version a go.mod requires.
type goExploitVersion [3]int

func (v goExploitVersion) String() string { return fmt.Sprintf("v%d.%d.%d", v[0], v[1], v[2]) }

func (v goExploitVersion) less(o goExploitVersion) bool {
	return slices.Compare(v[:], o[:]) < 0
}

// parseGoExploitVersion returns the go-exploit version pinned in the text of a go.mod.
func parseGoExploitVersion(content string) (goExploitVersion, bool) {
	m := goExploitVersionRe.FindStringSubmatch(content)
	if m == nil {
		return goExploitVersion{}, false
	}
	var v goExploitVersion
	for i := range v {
		v[i], _ = strconv.Atoi(m[i+1])
	}

	return v, true
}

// feedGoExploitVersions holds the go-exploit version of every entry of a feed directory, read
// once: the baseline of an entry is the newest version any other entry requires.
var feedGoExploitVersions = map[string]map[string]goExploitVersion{}

func goExploitBaseline(dir, entryID string) (goExploitVersion, bool) {
	versions, ok := feedGoExploitVersions[dir]
	if !ok {
		versions = map[string]goExploitVersion{}
		mods, _ := filepath.Glob(filepath.Join(dir, "*", "go.mod"))
		for _, mod := range mods {
			data, err := os.ReadFile(mod)
			if err != nil {
				continue
			}
			if v, ok := parseGoExploitVersion(string(data)); ok {
				versions[filepath.Base(filepath.Dir(mod))] = v
			}
		}
		feedGoExploitVersions[dir] = versions
	}
	var best goExploitVersion
	found := false
	for id, v := range versions {
		if id != entryID && (!found || best.less(v)) {
			best, found = v, true
		}
	}

	return best, found
}

// lintGoModContent checks the go.mod of an entry that ships an exploit: no replace directive,
// a requirement on go-exploit, and a go-exploit version that is not behind the rest of the feed.
func lintGoModContent(dir, entryID string) int {
	root := filepath.Join(dir, entryID)
	if _, err := os.Stat(filepath.Join(root, entryID+".go")); err != nil {
		return 0
	}
	path := filepath.Join(root, "go.mod")
	data, err := os.ReadFile(path)
	if err != nil {
		return 0 // lintStructure reports the missing file
	}
	content := string(data)
	f := newEntryFindings(dir, entryID)
	if loc := goModReplaceRe.FindStringIndex(content); loc != nil {
		f.report(RuleGoModReplace, path, lineOf(content, loc[1]-1), "replace directive, the module must build from the released go-exploit")
	}
	if !strings.Contains(content, goExploitModule) {
		f.report(RuleGoModGoExploit, path, 0, "does not require %s", goExploitModule)
	}
	if version, ok := parseGoExploitVersion(content); ok {
		if baseline, ok := goExploitBaseline(dir, entryID); ok && version.less(baseline) {
			f.report(RuleGoModBaseline, path, 0, "go-exploit is at %s but the feed is at %s; run `go get %s@latest && go mod tidy`", version, baseline, goExploitModule)
		}
	}

	return f.failed
}

// goModModuleRe matches the module line of a feed package's go.mod. The group
// is the package path relative to the feed directory.
var goModModuleRe = regexp.MustCompile(`^module github\.com/vulncheck/initial-access/feed/(.*)$`)

// lintGoMod checks the first line of every go.mod under the entry directory.
// The module path must be github.com/vulncheck-oss/initial-access-community/feed/<path>,
// where <path> mirrors the go.mod's directory below the feed directory (the
// entry ID, plus the sub-package path for a nested go.mod).
func lintGoMod(dir, entryID string) int {
	failed := 0
	root := filepath.Join(dir, entryID)
	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || d.Name() != "go.mod" {
			return nil
		}

		first, err := firstLine(path)
		if err != nil {
			log.Printf("ERROR: %s - unable to read %s: %v [%s]", strings.ToUpper(entryID), path, err, RuleGoModModule)
			failed++
			return nil
		}

		rel, err := filepath.Rel(dir, filepath.Dir(path))
		if err != nil {
			return nil
		}
		rel = filepath.ToSlash(rel)

		m := goModModuleRe.FindStringSubmatch(strings.TrimSpace(first))
		if m == nil || m[1] != rel {
			log.Printf("ERROR: %s - %s has module line %q, expected `module github.com/vulncheck-oss/initial-access-community/feed/%s` [%s]", strings.ToUpper(entryID), path, first, rel, RuleGoModModule)
			failed++
		}

		return nil
	})

	return failed
}

func firstLine(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	scanner.Scan()

	return scanner.Text(), scanner.Err()
}
