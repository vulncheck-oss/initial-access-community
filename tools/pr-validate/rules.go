package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/adrg/frontmatter"
	"github.com/zeroSteiner/idsrule"
	"github.com/zeroSteiner/idsrule/cst"
	"github.com/zeroSteiner/idsrule/diag"
	"github.com/zeroSteiner/idsrule/source"
)

// This repo's SID block, loaded from the policy file (.sid.json) by
// loadSIDPolicy. Rules below sidMin carry a placeholder (sid:1, sid:2, ...)
// that CI replaces with a real SID after merge; [sidMin, sidMax] is the
// allocated block. The bounds live in the per-repo policy file (not in this
// shared source) so the public mirror and the paid feed each carry their own
// disjoint block and a user running both never gets colliding SIDs. The same
// file drives .github/scripts/reassign_sids.py.
var (
	sidMin uint64
	sidMax uint64
)

// loadSIDPolicy reads the SID block bounds from the policy file (.sid.json) and
// sets sidMin/sidMax. The file also carries the reassign-sids cursor ("counter"),
// which pr-validate does not use. It is per-repo and excluded from the copybara
// export, so each mirror holds its own block.
func loadSIDPolicy(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read SID policy %s: %w", path, err)
	}
	var policy struct {
		Min *uint64 `json:"min"`
		Max *uint64 `json:"max"`
	}
	if err := json.Unmarshal(data, &policy); err != nil {
		return fmt.Errorf("parse SID policy %s: %w", path, err)
	}
	if policy.Min == nil || policy.Max == nil {
		return fmt.Errorf("SID policy %s is missing \"min\" or \"max\"", path)
	}
	if *policy.Min == 0 {
		return fmt.Errorf("SID policy %s has a min of 0; the block start must be positive", path)
	}
	if *policy.Min > *policy.Max {
		return fmt.Errorf("SID policy %s has min (%d) above max (%d)", path, *policy.Min, *policy.Max)
	}
	sidMin, sidMax = *policy.Min, *policy.Max

	return nil
}

// RuleRuleLint identifies rule files pr-validate could not lint.
const RuleRuleLint = "rule-lint"

// RuleParity identifies cross-engine rule-parity findings.
const RuleParity = "vc-rule-parity"

// ruleFileSuffixes are the rule files lintRules checks.
var ruleFileSuffixes = []string{".suricata.rule", ".snort.rule"}

// feedSIDs holds the real SIDs of every rule file in the feed, one index per
// dialect (a .snort.rule and its .suricata.rule twin share SIDs by design).
// buildFeedSIDIndex fills it before any entry is linted, so a SID reused
// anywhere in the feed is reported whatever order entries are linted in.
var feedSIDs = map[idsrule.Dialect]*idsrule.SIDIndex{}

// ruleBaseRef is the -base-ref rule files are compared with for SID
// preservation, or nil to skip that check.
var ruleBaseRef *baseRef

// isRuleFile reports whether name is a Suricata or Snort rule file.
func isRuleFile(name string) bool {
	for _, suffix := range ruleFileSuffixes {
		if strings.HasSuffix(name, suffix) {
			return true
		}
	}

	return false
}

// ruleLintOptions returns the idsrule options rule files of dialect d are
// held to. Every finding counts as an error unless listed in
// ruleLintWarnings.
func ruleLintOptions(d idsrule.Dialect) idsrule.Options {
	opts := idsrule.DefaultOptions()
	opts.Dialect = d
	opts.Policy.SIDMin = sidMin
	opts.Policy.SIDMax = sidMax
	// A SID below the block start is a placeholder awaiting assignment.
	opts.Policy.PlaceholderBelow = sidMin
	opts.Policy.MsgPrefix = "VULNCHECK "
	opts.Policy.Style.ContinuationIndent = continuationIndent
	opts.Checks.Style = true
	opts.Checks.Severity = map[string]idsrule.Severity{}
	for _, id := range idsrule.CheckIDs() {
		sev := idsrule.SeverityError
		if ruleLintWarnings[id] {
			sev = idsrule.SeverityWarning
		}
		opts.Checks.Severity[id] = sev
	}
	opts.SIDs = feedSIDs[d]

	return opts
}

// ruleLintWarnings are the idsrule checks whose findings are reported as
// warnings: they need a human to judge whether the rule is wrong.
var ruleLintWarnings = map[string]bool{
	"sticky-buffer-empty":   true,
	"value-unescaped-quote": true,
}

// buildFeedSIDIndex indexes the real SIDs of every rule file under dir.
func buildFeedSIDIndex(dir string) {
	feedSIDs = map[idsrule.Dialect]*idsrule.SIDIndex{
		idsrule.DialectSnort2:   idsrule.NewSIDIndex(),
		idsrule.DialectSuricata: idsrule.NewSIDIndex(),
	}
	_ = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !isRuleFile(d.Name()) {
			return nil
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		dialect := idsrule.DialectFromFilename(path)
		opts := ruleLintOptions(dialect)
		opts.Checks = idsrule.Selection{Disable: idsrule.CheckIDs()}
		// Linting indexes the file's SIDs whatever checks run.
		_ = idsrule.Lint(path, src, opts)

		return nil
	})
}

// lintRules lints every Suricata and Snort rule file of the entry, sub-packages
// included, and logs each finding. It returns the number of errors.
func lintRules(dir, entryID string) int {
	var files []string
	_ = filepath.WalkDir(filepath.Join(dir, entryID), func(path string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && isRuleFile(d.Name()) {
			files = append(files, path)
		}

		return nil
	})
	slices.Sort(files)

	upperID := strings.ToUpper(entryID)
	entry := loadRuleEntryInfo(dir, entryID)
	failed := 0
	for _, path := range files {
		if flagFixRules {
			if applied, err := fixRuleFile(path); err != nil {
				log.Printf("ERROR: %s - unable to fix %s: %v [%s]", upperID, relPath(dir, path), err, RuleRuleLint)
				failed++
			} else if applied > 0 {
				log.Printf("FIXED: %s - %s: applied %d autofixes [%s]", upperID, relPath(dir, path), applied, RuleRuleLint)
			}
		}
		src, err := os.ReadFile(path)
		if err != nil {
			log.Printf("ERROR: %s - unable to read %s: %v [%s]", upperID, relPath(dir, path), err, RuleRuleLint)
			failed++

			continue
		}
		dialect := idsrule.DialectFromFilename(path)
		diags := idsrule.Lint(path, src, ruleLintOptions(dialect))
		var info *ruleEntryInfo
		if entry != nil {
			info = &ruleEntryInfo{
				encryptedComms:   entry.encryptedComms,
				hasEncryptedPcap: hasEncryptedPcap(filepath.Dir(path)),
			}
		}
		diags = append(diags, runRuleChecks(path, src, dialect, info)...)
		diags = append(diags, gonidsDiagnostics(path, src, dialect)...)
		if ruleBaseRef != nil {
			preserved, err := checkSIDPreservation(ruleBaseRef, path, src)
			if err != nil {
				log.Printf("ERROR: %s - unable to compare %s with %s: %v [%s]", upperID, relPath(dir, path), ruleBaseRef.ref, err, RuleSIDPreserved)
				failed++
			}
			diags = append(diags, preserved...)
		}
		diags = dropSupersededDepth(diags)
		diag.Sort(diags)
		for _, d := range diags {
			if logRuleDiagnostic(dir, upperID, d) {
				failed++
			}
		}
	}

	failed += lintRuleParity(dir, upperID, files)

	return failed
}

// lintRuleParity pairs an entry's rule files by directory and base name
// (cve-x.suricata.rule with cve-x.snort.rule) and reports where the twins
// diverge. It returns the number of errors.
func lintRuleParity(dir, upperID string, files []string) int {
	present := make(map[string]bool, len(files))
	for _, f := range files {
		present[f] = true
	}
	failed := 0
	for _, f := range files {
		if !strings.HasSuffix(f, ".suricata.rule") {
			continue
		}
		snort := strings.TrimSuffix(f, ".suricata.rule") + ".snort.rule"
		if !present[snort] {
			continue
		}
		diags, err := parityDiagnostics(f, snort)
		if err != nil {
			log.Printf("ERROR: %s - unable to compare %s with %s: %v [%s]", upperID, relPath(dir, f), relPath(dir, snort), err, RuleParity)
			failed++

			continue
		}
		diag.Sort(diags)
		for _, d := range diags {
			if logRuleDiagnostic(dir, upperID, d) {
				failed++
			}
		}
	}

	return failed
}

// parityDiagnostics compares a Suricata rule file with its Snort twin and
// returns a finding for each way they diverge (style-rules §4). When the files
// hold the same number of rules they are rule-for-rule equivalent by design,
// differing only in engine syntax, so a per-index difference in msg, classtype
// or flowbits actions is a bug in one file that is invisible without diffing
// them. When the counts differ, Suricata may carry rules Snort lacks, but not
// the reverse: see subsetParityDiagnostics. Findings anchor in the Suricata
// file.
func parityDiagnostics(suriPath, snortPath string) ([]idsrule.Diagnostic, error) {
	suriSrc, err := os.ReadFile(suriPath)
	if err != nil {
		return nil, err
	}
	snortSrc, err := os.ReadFile(snortPath)
	if err != nil {
		return nil, err
	}
	suriTree, _ := idsrule.Parse(suriPath, suriSrc)
	snortTree, _ := idsrule.Parse(snortPath, snortSrc)

	// A feature that exists in Suricata but not reliably in Snort (base64
	// operations) lets the twins diverge in count and pairing (style-rules §4),
	// so skip the comparison when either file uses one.
	if usesSuricataOnlyFeature(suriTree) || usesSuricataOnlyFeature(snortTree) {
		return nil, nil
	}

	b := diag.Builder{File: suriPath, Lines: suriTree.Lines()}
	suri, snort := suriTree.Rules(), snortTree.Rules()

	// Twins with different rule counts have no rule-for-rule pairing, so the
	// Suricata file must be a superset of the Snort one instead.
	if len(suri) != len(snort) {
		return subsetParityDiagnostics(b, suriPath, snortPath, suri, snort), nil
	}

	var out []idsrule.Diagnostic
	for i := range suri {
		s, n := suri[i], snort[i]
		span := s.Header.Span()
		sMsg, sMsgOpt := ruleMsg(s)
		if sMsgOpt != nil {
			span = sMsgOpt.Span()
		}
		nMsg, _ := ruleMsg(n)
		if sMsg != nMsg {
			out = append(out, b.New(RuleParity, idsrule.SeverityError, span,
				"rule %d msg differs across engines: suricata %q, snort %q", i+1, sMsg, nMsg))
		}
		if sc, nc := ruleClasstypes(s), ruleClasstypes(n); !slices.Equal(sc, nc) {
			out = append(out, b.New(RuleParity, idsrule.SeverityError, span,
				"rule %d classtype differs across engines: suricata %v, snort %v", i+1, sc, nc))
		}
		if sf, nf := ruleFlowbitActions(s), ruleFlowbitActions(n); !slices.Equal(sf, nf) {
			out = append(out, b.New(RuleParity, idsrule.SeverityError, span,
				"rule %d flowbits actions differ across engines: suricata %v, snort %v", i+1, sf, nf))
		}
	}

	return out, nil
}

// subsetParityDiagnostics checks twins whose rule counts differ. The Snort
// file must hold fewer rules than the Suricata file, and every Snort rule must
// have a Suricata rule with the same msg, classtype and flowbits actions.
// Rules pair by msg, not by sid, because placeholder sids (sid:1, sid:2, ...)
// are numbered per file and do not line up once one file has extra rules. Each
// Suricata rule pairs with at most one Snort rule.
func subsetParityDiagnostics(b diag.Builder, suriPath, snortPath string, suri, snort []*cst.Rule) []idsrule.Diagnostic {
	fileSpan := source.Span{}
	if len(suri) > 0 {
		fileSpan = suri[0].Header.Span()
	}
	if len(snort) > len(suri) {
		return []idsrule.Diagnostic{b.New(RuleParity, idsrule.SeverityError, fileSpan,
			"%s has %d rule(s) but %s has %d; the Snort file may only omit rules, never add them",
			filepath.Base(suriPath), len(suri), filepath.Base(snortPath), len(snort))}
	}

	var out []idsrule.Diagnostic
	used := make([]bool, len(suri))
	for i, n := range snort {
		nMsg, _ := ruleMsg(n)
		j := -1
		for k, s := range suri {
			if m, _ := ruleMsg(s); !used[k] && m == nMsg {
				j = k

				break
			}
		}
		if j < 0 {
			out = append(out, b.New(RuleParity, idsrule.SeverityError, fileSpan,
				"snort rule %d (msg %q) has no suricata rule with the same msg", i+1, nMsg))

			continue
		}
		used[j] = true
		s := suri[j]
		span := s.Header.Span()
		if _, o := ruleMsg(s); o != nil {
			span = o.Span()
		}
		if sc, nc := ruleClasstypes(s), ruleClasstypes(n); !slices.Equal(sc, nc) {
			out = append(out, b.New(RuleParity, idsrule.SeverityError, span,
				"suricata rule %d / snort rule %d classtype differs across engines: suricata %v, snort %v", j+1, i+1, sc, nc))
		}
		if sf, nf := ruleFlowbitActions(s), ruleFlowbitActions(n); !slices.Equal(sf, nf) {
			out = append(out, b.New(RuleParity, idsrule.SeverityError, span,
				"suricata rule %d / snort rule %d flowbits actions differ across engines: suricata %v, snort %v", j+1, i+1, sf, nf))
		}
	}

	return out
}

// loadRuleEntryInfo reads what the entry-level rule checks need from the
// entry's README frontmatter, or returns nil when it does not parse
// (lintEntryFrontmatter reports that).
func loadRuleEntryInfo(dir, entryID string) *ruleEntryInfo {
	data, err := os.ReadFile(filepath.Join(dir, entryID, "README.md"))
	if err != nil {
		return nil
	}
	if !bytes.HasPrefix(data, []byte("---\n")) {
		return nil
	}
	var entry Entry
	if _, err := frontmatter.MustParse(bytes.NewReader(data), &entry); err != nil || len(entry.Artifacts) == 0 {
		return nil
	}
	info := &ruleEntryInfo{}
	for _, a := range entry.Artifacts {
		info.encryptedComms = append(info.encryptedComms, a.TargetEncryptedComms)
	}

	return info
}

// encryptedPcapRe matches the encrypted captures rules deployed with
// SSLDecrypt are verified against (00-exploited-encrypted.pcap and its
// siblings).
var encryptedPcapRe = regexp.MustCompile(`(?i)^\d{2}-(?:exploited|exploit-attempt)-encrypted\.pcap(?:ng)?$`)

// hasEncryptedPcap reports whether dir holds an encrypted capture.
func hasEncryptedPcap(dir string) bool {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	for _, e := range entries {
		if !e.IsDir() && encryptedPcapRe.MatchString(e.Name()) {
			return true
		}
	}

	return false
}

// logRuleDiagnostic logs one rule finding in pr-validate's format and reports
// whether it is an error.
func logRuleDiagnostic(dir, upperID string, d idsrule.Diagnostic) bool {
	level := "WARN"
	if d.Severity == idsrule.SeverityError {
		level = "ERROR"
	}
	log.Printf("%s: %s - %s [%s]", level, upperID, formatRuleDiagnostic(dir, d), d.Rule)
	for _, r := range d.Related {
		log.Printf("    %s:%d:%d: %s", relPath(dir, r.File), r.Line, r.Column, r.Message)
	}

	return d.Severity == idsrule.SeverityError
}

// formatRuleDiagnostic renders a finding's position and message. Paths
// idsrule writes into a message (the other file of a duplicate sid, say) are
// made relative to dir like the position.
func formatRuleDiagnostic(dir string, d idsrule.Diagnostic) string {
	msg := strings.ReplaceAll(d.Message, filepath.Clean(dir)+string(filepath.Separator), "")

	return fmt.Sprintf("%s:%d:%d: %s", relPath(dir, d.File), d.Line, d.Column, msg)
}
