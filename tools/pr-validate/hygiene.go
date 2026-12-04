package main

import (
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// The hygiene checks are the `hygiene` group of the validate_package tool (vc-iai ship skill),
// ported so the PR gate and the pre-PR validator report the same findings.
const (
	// RuleStaleFile identifies build output and scratch files left in an entry.
	RuleStaleFile = "vc-stale-file"
	// RuleTrailingWhitespace identifies lines ending in a run of whitespace.
	RuleTrailingWhitespace = "vc-trailing-whitespace"
	// RuleFinalNewline identifies text files that do not end with a newline.
	RuleFinalNewline = "vc-final-newline"
	// RuleAIGlyph identifies em dashes and unicode arrows in shipped text.
	RuleAIGlyph = "vc-ai-glyph"
	// RuleDockerfileNoopSed identifies a sed that replaces a string with itself.
	RuleDockerfileNoopSed = "vc-dockerfile-noop-sed"
)

// trailingWhitespaceMin is the shortest run of trailing whitespace that is reported. Shorter
// runs are left to the formatters; a run this long is a pasted table or terminal line.
const trailingWhitespaceMin = 5

// hygieneFindingLimit caps the findings one check reports for one entry.
const hygieneFindingLimit = 30

// textExtensions are the files checked for whitespace, the final newline and glyphs. Captures,
// binaries and build output are left out.
var textExtensions = map[string]bool{
	".go": true, ".mod": true, ".sum": true, ".md": true, ".rule": true, ".yara": true,
	".yaml": true, ".yml": true, ".toml": true, ".json": true, ".txt": true, ".sh": true,
	".py": true,
}

// staleGlobs are the scratch files of a development session, matched in the entry directory.
var staleGlobs = []string{"*.results.txt", "capture_*.py", "test_*.py", "*.pyc"}

// aiGlyphs are the glyphs that read as machine-generated prose. Shipped text uses ASCII: ':' or
// ',' for the em dash and '->' for an arrow.
var aiGlyphs = map[rune]string{
	'—': "em dash",
	'―': "horizontal bar",
	'→': "arrow",
	'↳': "arrow",
	'⇒': "arrow",
	'⇨': "arrow",
	'↔': "arrow",
	'➜': "arrow",
	'➔': "arrow",
	'⟶': "arrow",
}

// sedDelimiters are the delimiters looked for after the `s` of a sed substitution.
const sedDelimiters = "|/#@,:"

// lintHygiene is the hygiene stage: stale files in the entry directory, then whitespace, the
// final newline and glyphs in every text file, then no-op sed lines in the Dockerfiles.
func lintHygiene(dir, entryID string) int {
	root := filepath.Join(dir, entryID)
	f := newEntryFindings(dir, entryID)

	checkStaleFiles(f, root, entryID, entryRootNames(root))

	files := entryTextFiles(root)
	trailing := &findingBudget{}
	glyphs := &findingBudget{}
	for _, path := range files {
		data, err := os.ReadFile(path)
		if err != nil || len(data) == 0 {
			continue
		}
		if data[len(data)-1] != '\n' {
			f.report(RuleFinalNewline, path, 0, "does not end with a newline")
		}
		if !utf8.Valid(data) {
			continue
		}
		for i, line := range textLines(string(data)) {
			if trailingWhitespace(line) >= trailingWhitespaceMin && trailing.take() {
				f.report(RuleTrailingWhitespace, path, i+1, "trailing whitespace")
			}
			if kinds := lineGlyphs(line); len(kinds) != 0 && glyphs.take() {
				f.report(RuleAIGlyph, path, i+1, "%s; use ASCII (':' or ',' for the em dash, '->' for an arrow)", strings.Join(kinds, ", "))
			}
		}
	}
	if trailing.dropped > 0 {
		f.note(RuleTrailingWhitespace, "%d more findings not shown", trailing.dropped)
	}
	if glyphs.dropped > 0 {
		f.note(RuleAIGlyph, "%d more findings not shown", glyphs.dropped)
	}

	checkDockerfileNoopSed(f, root)

	return f.failed
}

// findingBudget limits the findings of one check for one entry and counts the ones it dropped.
type findingBudget struct {
	used    int
	dropped int
}

// take reports whether one more finding may be logged.
func (b *findingBudget) take() bool {
	if b.used >= hygieneFindingLimit {
		b.dropped++

		return false
	}
	b.used++

	return true
}

// skippedDir reports whether a directory is left out of the hygiene walk: hidden directories,
// build output and vendored code.
func skippedDir(name string) bool {
	return strings.HasPrefix(name, ".") || name == "build" || name == "vendor"
}

// entryTextFiles returns the text files of an entry. A symlink is not followed: its target is
// either another file of the entry, which is walked on its own, or a shared file of the
// repository, which is not this entry's to fix.
func entryTextFiles(root string) []string {
	var files []string
	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if path != root && skippedDir(d.Name()) {
				return filepath.SkipDir
			}

			return nil
		}
		if !d.Type().IsRegular() || strings.HasPrefix(d.Name(), ".") {
			return nil
		}
		if textExtensions[filepath.Ext(d.Name())] || d.Name() == "Makefile" || d.Name() == "Dockerfile" {
			files = append(files, path)
		}

		return nil
	})

	return files
}

// textLines splits text into its lines, without the line endings.
func textLines(text string) []string {
	lines := strings.Split(text, "\n")
	if lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	for i, line := range lines {
		lines[i] = strings.TrimSuffix(line, "\r")
	}

	return lines
}

// trailingWhitespace returns the number of whitespace characters a line ends with.
func trailingWhitespace(line string) int {
	return utf8.RuneCountInString(line) - utf8.RuneCountInString(strings.TrimRightFunc(line, unicode.IsSpace))
}

// lineGlyphs returns the kinds of AI-tell glyphs a line holds, each kind once, sorted.
func lineGlyphs(line string) []string {
	var kinds []string
	for _, r := range line {
		kind, ok := aiGlyphs[r]
		if !ok {
			continue
		}
		pos := 0
		for pos < len(kinds) && kinds[pos] < kind {
			pos++
		}
		if pos < len(kinds) && kinds[pos] == kind {
			continue
		}
		kinds = append(kinds[:pos], append([]string{kind}, kinds[pos:]...)...)
	}

	return kinds
}

// checkStaleFiles reports build output and scratch files in the entry directory: the compiled
// exploit, a build/ directory, validation result files and capture or test scripts.
func checkStaleFiles(f *entryFindings, root, entryID string, names rootNames) {
	if slices.Contains(names.files, entryID) {
		f.report(RuleStaleFile, filepath.Join(root, entryID), 0, "compiled binary, remove it")
	}
	if slices.Contains(names.dirs, "build") {
		f.report(RuleStaleFile, filepath.Join(root, "build"), 0, "build directory, run `make clean`")
	}
	for _, pattern := range staleGlobs {
		for _, name := range names.files {
			if ok, _ := filepath.Match(pattern, name); ok {
				f.report(RuleStaleFile, filepath.Join(root, name), 0, "leftover %s file, remove it", pattern)
			}
		}
	}
}

// checkDockerfileNoopSed reports a sed substitution whose pattern and replacement are the same
// string, in any Dockerfile of the entry. The target Dockerfiles start from a template, and such
// a line is a customization that was never filled in.
func checkDockerfileNoopSed(f *entryFindings, root string) {
	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if path != root && skippedDir(d.Name()) {
				return filepath.SkipDir
			}

			return nil
		}
		if !d.Type().IsRegular() || !strings.HasPrefix(d.Name(), "Dockerfile") {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil || !utf8.Valid(data) {
			return nil
		}
		for i, line := range textLines(string(data)) {
			if !strings.Contains(line, "sed") {
				continue
			}
			if same, ok := noopSed(line); ok {
				f.report(RuleDockerfileNoopSed, path, i+1, "sed replaces %q with itself, drop the line", same)
			}
		}

		return nil
	})
}

// noopSed returns the string a sed substitution in line replaces with itself, if there is one.
// A substitution is an `s` that does not end a word, a delimiter, the pattern, the delimiter,
// the replacement and the delimiter again.
func noopSed(line string) (string, bool) {
	for i := 0; i+1 < len(line); i++ {
		if line[i] != 's' || !strings.ContainsRune(sedDelimiters, rune(line[i+1])) {
			continue
		}
		if i > 0 && (unicode.IsLetter(rune(line[i-1])) || unicode.IsDigit(rune(line[i-1]))) {
			continue
		}
		delim := line[i+1]
		rest := line[i+2:]
		mid := strings.IndexByte(rest, delim)
		if mid < 0 {
			continue
		}
		end := strings.IndexByte(rest[mid+1:], delim)
		if end < 0 {
			continue
		}
		pattern, replacement := rest[:mid], rest[mid+1:mid+1+end]
		if pattern == replacement {
			return pattern, true
		}
		i += 2 + mid + 1 + end
	}

	return "", false
}
