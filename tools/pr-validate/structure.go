package main

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/adrg/frontmatter"
	"go.yaml.in/yaml/v3"
)

// The structure checks are the `structure` group of the validate_package tool (vc-iai ship
// skill), ported so the PR gate and the pre-PR validator report the same findings. They look at
// the entry directory itself: sub-packages keep their own layout.
const (
	// RuleRequiredFile identifies a file an exploit entry must ship.
	RuleRequiredFile = "vc-required-file"
	// RuleDetectionAsset identifies an entry without exploit that ships no detection either.
	RuleDetectionAsset = "vc-detection-asset"
	// RuleFileName identifies a rule file that is not named after its entry.
	RuleFileName = "vc-file-name"
	// RuleSingleGoFile identifies Go files beside the exploit source.
	RuleSingleGoFile = "vc-single-go-file"
	// RuleYaraScanTarget identifies a YARA file that does not say what it scans.
	RuleYaraScanTarget = "vc-yara-scan-target"
	// RuleTargetDir identifies a target directory with the wrong name or without README.
	RuleTargetDir = "vc-target-dir"
	// RuleTargetReadme identifies a target README whose commands cannot run as written.
	RuleTargetReadme = "vc-target-readme"
	// RuleComposeImageTag identifies a target image without an exact version tag.
	RuleComposeImageTag = "vc-compose-image-tag"
	// RulePcapName identifies a capture that does not follow the naming convention.
	RulePcapName = "vc-pcap-name"
)

// requiredExploitFiles are the files of an entry that ships an exploit, with what each is.
var requiredExploitFiles = []struct{ name, what string }{
	{"Dockerfile", "the exploit build container"},
	{"Makefile", "the build system"},
	{"go.mod", "the Go module file"},
	{"go.sum", "the Go dependency checksums"},
}

// sharedGoFiles are the Go files allowed beside the exploit source: they are symlinks into
// shared trees and do not split the module.
var sharedGoFiles = []string{"verification.go", "reverse_shell.go"}

// localScanArtifact is the one YARA scan target that ships with the entry: a captured log. An
// absolute path names a file on the target host and needs no local copy.
const localScanArtifact = "var/log/syslog"

var (
	yaraRuleRe     = regexp.MustCompile(`(?m)^\s*(?:private\s+|global\s+)*rule\s+\w+`)
	yaraFileMetaRe = regexp.MustCompile(`(?m)^\s*file\s*=\s*"([^"]*)"`)

	// pcapNameRe is NN-(exploited|exploit-attempt)-(un)encrypted.pcap. The groups are the
	// index, the status and the encryption.
	pcapNameRe = regexp.MustCompile(`^(\d{2})-(exploited|exploit-attempt)-((?:un)?encrypted)\.pcap(?:ng)?$`)

	composeBuildCommandRe = regexp.MustCompile(`docker[- ]compose\s+(?:[^\n|&;]*\s)?build\b`)
	composeBuildSectionRe = regexp.MustCompile(`(?m)^\s+build:`)
)

// lintStructure is the structure stage.
func lintStructure(dir, entryID string) int {
	root := filepath.Join(dir, entryID)
	f := newEntryFindings(dir, entryID)
	names := entryRootNames(root)
	fail := func(rule, path, format string, args ...any) {
		f.report(rule, path, 0, format, args...)
	}

	exploit := entryID + ".go"
	if slices.Contains(names.files, exploit) {
		for _, required := range requiredExploitFiles {
			if !slices.Contains(names.files, required.name) {
				fail(RuleRequiredFile, filepath.Join(root, required.name), "missing, an entry with an exploit ships %s", required.what)
			}
		}
	} else if !entryHasGoSource(root) && !entryHasDetectionAsset(root) && !isPointerEntry(root, entryID) {
		fail(RuleDetectionAsset, root, "no exploit and no detection: ship a .suricata.rule, .snort.rule, .yara or .pcap file, or link the CVE that carries the exploit with `related:` or `chain:`")
	}

	var extras []string
	for _, name := range names.files {
		if strings.HasSuffix(name, ".go") && name != exploit && !slices.Contains(sharedGoFiles, name) {
			extras = append(extras, name)
		}
	}
	if len(extras) != 0 {
		fail(RuleSingleGoFile, root, "one .go file per exploit, named %s; found also %s", exploit, strings.Join(extras, ", "))
	}

	for _, suffix := range []string{".snort.rule", ".yara"} {
		var found []string
		for _, name := range names.files {
			if strings.HasSuffix(name, suffix) {
				found = append(found, name)
			}
		}
		if len(found) != 0 && !slices.Contains(found, entryID+suffix) {
			fail(RuleFileName, root, "expected %s, found %s", entryID+suffix, strings.Join(found, ", "))
		}
	}

	checkYaraScanTarget(f, root, names.files)
	checkTargetDir(f, root, entryID, names.dirs)
	checkPcapNames(f, root, names.files)

	return f.failed
}

// rootNames are the names found directly in an entry directory. A symlink counts as what it
// points to.
type rootNames struct {
	files []string
	dirs  []string
}

func entryRootNames(root string) rootNames {
	var names rootNames
	dirEntries, err := os.ReadDir(root)
	if err != nil {
		return names
	}
	for _, d := range dirEntries {
		info, err := os.Stat(filepath.Join(root, d.Name()))
		if err != nil {
			continue
		}
		if info.IsDir() {
			names.dirs = append(names.dirs, d.Name())
		} else {
			names.files = append(names.files, d.Name())
		}
	}

	return names
}

// entryHasGoSource reports whether the entry holds Go source below its directory, which is the
// case of an entry split into sub-packages: such an entry has an exploit without a top-level
// source file.
func entryHasGoSource(root string) bool {
	return entryHasFile(root, func(name string) bool { return strings.HasSuffix(name, ".go") })
}

// entryHasDetectionAsset reports whether the entry ships a rule file or a capture.
func entryHasDetectionAsset(root string) bool {
	return entryHasFile(root, func(name string) bool {
		for _, suffix := range []string{".suricata.rule", ".snort.rule", ".yara", ".sigma.yml", ".pcap", ".pcapng"} {
			if strings.HasSuffix(name, suffix) {
				return true
			}
		}

		return false
	})
}

func entryHasFile(root string, match func(name string) bool) bool {
	found := false
	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || found {
			return fs.SkipAll
		}
		if d.IsDir() {
			if path != root && skippedDir(d.Name()) {
				return filepath.SkipDir
			}

			return nil
		}
		if match(d.Name()) {
			found = true
		}

		return nil
	})

	return found
}

// isPointerEntry reports whether the entry is a README that documents one CVE of a set and
// points, with `related:` or `chain:`, at the entry that ships the exploit. Such an entry needs
// no detection of its own.
func isPointerEntry(root, entryID string) bool {
	data, err := os.ReadFile(filepath.Join(root, "README.md"))
	if err != nil {
		return false
	}
	var entry Entry
	if _, err := frontmatter.Parse(strings.NewReader(string(data)), &entry); err != nil || len(entry.Artifacts) == 0 {
		return false
	}
	for _, linked := range append(slices.Clone(entry.Artifacts[0].Related), entry.Artifacts[0].Chain...) {
		linked = strings.ToUpper(linked)
		if strings.HasPrefix(linked, "CVE-") && linked != strings.ToUpper(entryID) {
			return true
		}
	}

	return false
}

// checkYaraScanTarget requires every YARA file to name what its rules scan in a `file = "..."`
// meta, and the capture to ship with the entry when that target is var/log/syslog. A rule with
// no declared target cannot be tested by a reviewer.
func checkYaraScanTarget(f *entryFindings, root string, files []string) {
	wantsSyslog := false
	for _, name := range files {
		if !strings.HasSuffix(name, ".yara") {
			continue
		}
		path := filepath.Join(root, name)
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		declared := yaraFileMetaRe.FindAllStringSubmatch(string(data), -1)
		for _, m := range declared {
			if strings.TrimPrefix(strings.TrimSpace(m[1]), "./") == localScanArtifact {
				wantsSyslog = true
			}
		}
		if len(declared) == 0 && yaraRuleRe.Match(data) {
			f.report(RuleYaraScanTarget, path, 0, "no `file = \"...\"` meta naming what the rule scans (a path on the target, or %s when the capture ships with the entry)", localScanArtifact)
		}
	}
	if wantsSyslog {
		syslog := filepath.Join(root, filepath.FromSlash(localScanArtifact))
		if info, err := os.Stat(syslog); err != nil || !info.Mode().IsRegular() {
			f.report(RuleYaraScanTarget, syslog, 0, "a YARA rule declares file = %q but the capture is not in the entry", localScanArtifact)
		}
	}
}

// checkTargetDir checks the target lab of an entry: the directory is named target-<entry>, it
// has a README, the README's commands run as written from that directory, and the compose file
// pins an exact image version.
func checkTargetDir(f *entryFindings, root, entryID string, dirs []string) {
	var targets []string
	for _, name := range dirs {
		if strings.HasPrefix(name, dockerPrefix) {
			targets = append(targets, name)
		}
	}
	if len(targets) == 0 {
		return
	}

	expected := dockerPrefix + entryID
	if !slices.Contains(targets, expected) {
		f.report(RuleTargetDir, root, 0, "expected a target directory named %s, found %s", expected, strings.Join(targets, ", "))

		return
	}

	target := filepath.Join(root, expected)
	composes := targetComposeFiles(target)
	checkComposeImageTags(f, composes)

	readme := filepath.Join(target, "README.md")
	data, err := os.ReadFile(readme)
	if err != nil {
		f.report(RuleTargetDir, readme, 0, "missing, the target directory documents how to build and start the target")

		return
	}

	cdRe := regexp.MustCompile(`\bcd\s+` + regexp.QuoteMeta(expected) + `\b`)
	for i, line := range textLines(string(data)) {
		if cdRe.MatchString(line) {
			f.report(RuleTargetReadme, readme, i+1, "the README is already in %s/, start at `docker compose up -d`", expected)
		}
	}

	if composeBuildCommandRe.Match(data) {
		buildable := false
		for _, compose := range composes {
			if content, err := os.ReadFile(compose); err == nil && composeBuildSectionRe.Match(content) {
				buildable = true
			}
		}
		if !buildable {
			f.report(RuleTargetReadme, readme, 0, "documents `docker compose build` but no service of the compose file has a `build:` section, so the command builds nothing and drops its --build-arg; use `docker build --build-arg ... .` or add `build:`")
		}
	}
}

// targetComposeFiles returns the compose files of a target directory.
func targetComposeFiles(target string) []string {
	var composes []string
	for _, pattern := range []string{"docker-compose*.yml", "docker-compose*.yaml"} {
		matches, _ := filepath.Glob(filepath.Join(target, pattern))
		composes = append(composes, matches...)
	}

	return composes
}

// checkComposeImageTags requires every service image of the target compose files to carry an
// exact version. An image without tag is `latest` too.
func checkComposeImageTags(f *entryFindings, composes []string) {
	for _, compose := range composes {
		data, err := os.ReadFile(compose)
		if err != nil {
			continue
		}
		var doc struct {
			Services map[string]struct {
				Image string `yaml:"image"`
			} `yaml:"services"`
		}
		if err := yaml.Unmarshal(data, &doc); err != nil {
			continue
		}
		services := make([]string, 0, len(doc.Services))
		for name := range doc.Services {
			services = append(services, name)
		}
		sort.Strings(services)
		for _, name := range services {
			image := doc.Services[name].Image
			if image == "" || imageHasExactTag(image) {
				continue
			}
			f.report(RuleComposeImageTag, compose, 0, "services.%s.image is %q, pin the exact vulnerable version, not latest", name, image)
		}
	}
}

// imageHasExactTag reports whether an image reference names a version: a digest, or a tag other
// than latest. A reference that does not parse is left to the compose lint.
func imageHasExactTag(image string) bool {
	ref, err := ParseReference(image)

	return err != nil || ref.Digest != "" || ref.Tag != "latest"
}

// checkPcapNames requires the captures in the entry directory to be named
// NN-(exploited|exploit-attempt)-(un)encrypted.pcap, with the indices of each status and
// encryption pair running from 00 without a gap.
func checkPcapNames(f *entryFindings, root string, files []string) {
	indices := map[string][]int{}
	var buckets []string
	for _, name := range files {
		if !strings.HasSuffix(name, ".pcap") && !strings.HasSuffix(name, ".pcapng") {
			continue
		}
		m := pcapNameRe.FindStringSubmatch(name)
		if m == nil {
			f.report(RulePcapName, filepath.Join(root, name), 0, "expected NN-(exploited|exploit-attempt)-(un)encrypted.pcap")

			continue
		}
		index, _ := strconv.Atoi(m[1])
		bucket := m[2] + " " + m[3]
		if _, ok := indices[bucket]; !ok {
			buckets = append(buckets, bucket)
		}
		indices[bucket] = append(indices[bucket], index)
	}
	sort.Strings(buckets)
	for _, bucket := range buckets {
		found := indices[bucket]
		sort.Ints(found)
		for want, got := range found {
			if want != got {
				f.report(RulePcapName, root, 0, "the %s captures are numbered %v, expected them to run from 00 without a gap", bucket, found)

				break
			}
		}
	}
}
