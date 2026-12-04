package main

import (
	"fmt"
	"log"
	"strings"
)

// baseFeed is what the checks ported from validate_package need to know about the feed at
// -base-ref: which entries were already there, and which of them already had a `goexploit:`
// block in their README. It is read with two git commands for the whole run, whatever the
// number of entries, and only when a check asks for it.
type baseFeed struct {
	entries   map[string]bool
	goexploit map[string]bool
}

// baseFeeds holds the baseFeed of each feed directory.
var baseFeeds = map[string]*baseFeed{}

// loadBaseFeed returns the baseFeed of dir, or nil without -base-ref.
func loadBaseFeed(dir string) *baseFeed {
	if ruleBaseRef == nil {
		return nil
	}
	if feed, ok := baseFeeds[dir]; ok {
		return feed
	}
	feed := &baseFeed{entries: map[string]bool{}, goexploit: map[string]bool{}}
	baseFeeds[dir] = feed
	rel, err := ruleBaseRef.pathAtRef(dir)
	if err != nil {
		return feed
	}
	readmes := rel + "/*/README.md"
	// entryOf returns the entry of a `<rel>/<entry>/README.md` path, with or without the
	// `<ref>:` prefix git grep prints.
	entryOf := func(path string) (string, bool) {
		_, path, _ = strings.Cut(path, rel+"/")
		entry, file, ok := strings.Cut(path, "/")

		return entry, ok && file == "README.md"
	}
	if out, err := git(ruleBaseRef.toplevel, "ls-tree", "-r", "--name-only", ruleBaseRef.ref, "--", rel); err == nil {
		for _, path := range strings.Split(string(out), "\n") {
			if entry, ok := entryOf(path); ok {
				feed.entries[entry] = true
			}
		}
	}
	// git grep exits 1 when nothing matches, which leaves the set empty.
	if out, err := git(ruleBaseRef.toplevel, "grep", "-l", "-E", `^[[:space:]]+goexploit:`, ruleBaseRef.ref, "--", readmes); err == nil {
		for _, path := range strings.Split(string(out), "\n") {
			if entry, ok := entryOf(path); ok {
				feed.goexploit[entry] = true
			}
		}
	}

	return feed
}

// entryExistsAtBase reports whether an entry was already in the feed at -base-ref. It is a
// variable so the tests can set it without a repository.
var entryExistsAtBase = func(dir, entryID string) bool {
	feed := loadBaseFeed(dir)

	return feed != nil && feed.entries[entryID]
}

// entryFindings logs the findings of the checks ported from validate_package for one entry.
//
// Those checks are newer than most of the feed. An entry that was already in the feed at
// -base-ref predates them, so its findings are warnings: touching an old entry must not force
// its author to rewrite it. An entry that the PR adds gets errors, and so does every entry when
// no -base-ref is given, which is how the tool is run on one entry before a PR.
type entryFindings struct {
	dir     string
	upperID string
	legacy  bool
	failed  int
}

func newEntryFindings(dir, entryID string) *entryFindings {
	return &entryFindings{dir: dir, upperID: strings.ToUpper(entryID), legacy: entryExistsAtBase(dir, entryID)}
}

// report logs one finding at path, a file or directory of the entry. line is 0 when the finding
// is not about one line.
func (f *entryFindings) report(rule, path string, line int, format string, args ...any) {
	where := relPath(f.dir, path)
	if line > 0 {
		where = fmt.Sprintf("%s:%d", where, line)
	}
	level := "ERROR"
	if f.legacy {
		level = "WARN"
	} else {
		f.failed++
	}
	log.Printf("%s: %s - %s: %s [%s]", level, f.upperID, where, fmt.Sprintf(format, args...), rule)
}

// note logs a remark that is never an error.
func (f *entryFindings) note(rule, format string, args ...any) {
	log.Printf("WARN: %s - %s [%s]", f.upperID, fmt.Sprintf(format, args...), rule)
}
