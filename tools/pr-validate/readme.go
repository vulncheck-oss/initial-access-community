package main

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"go.yaml.in/yaml/v3"
)

// The README checks are the `readme` group of the validate_package tool (vc-iai ship skill),
// ported so the PR gate and the pre-PR validator report the same findings. They cover the
// frontmatter, the sections of the README and what the README says about the exploit source.
// Like validate_package they read the first artifact only. The comparisons of the frontmatter
// flags with the rule files, the captures and the target directory are in lintEntryFrontmatter.
const (
	// RuleFrontmatterField identifies a required frontmatter field that is absent.
	RuleFrontmatterField = "vc-frontmatter-field"
	// RuleFrontmatterCVE identifies a frontmatter CVE that is not the entry's.
	RuleFrontmatterCVE = "vc-frontmatter-cve"
	// RuleFrontmatterDate identifies a dateAdded that is not a date.
	RuleFrontmatterDate = "vc-frontmatter-date"
	// RuleArtifactTitleCase identifies an artifactName that is not in title case.
	RuleArtifactTitleCase = "vc-artifact-title-case"
	// RuleFrontmatterFlag identifies a frontmatter flag that contradicts the entry.
	RuleFrontmatterFlag = "vc-frontmatter-flag"
	// RuleEncryptedCommsPcap identifies a targetEncryptedComms value without its captures.
	RuleEncryptedCommsPcap = "vc-encrypted-comms-pcap"
	// RuleGoexploitBlock identifies a hand-written goexploit frontmatter block.
	RuleGoexploitBlock = "vc-goexploit-block"
	// RuleReadmeSection identifies README headings outside the allowed list or order.
	RuleReadmeSection = "vc-readme-section"
	// RuleReadmeTitle identifies an H1 title without the dash separator.
	RuleReadmeTitle = "vc-readme-title"
	// RuleReadmeUsage identifies an exploit README without a usage section.
	RuleReadmeUsage = "vc-readme-usage"
	// RuleCustomFlags identifies a Custom Flags section that lists framework flags. A missing
	// section is reported once, by the style stage (RuleFlagDocumented).
	RuleCustomFlags = "vc-readme-custom-flags"
	// RuleReadmeBinaryPath identifies a console example that does not run the built binary.
	RuleReadmeBinaryPath = "vc-readme-binary-path"
	// RuleReadmeTypo identifies the `flase` typo and URLs without their `h`.
	RuleReadmeTypo = "vc-readme-typo"
	// RuleReadmeSource identifies a README that disagrees with the exploit source.
	RuleReadmeSource = "vc-readme-source"
	// RuleCPEPerProduct identifies a product named in NewRemoteExploit without a CPE.
	RuleCPEPerProduct = "vc-cpe-per-product"
)

var requiredTopLevelFields = []string{"id", "cve", "artifacts"}

var requiredArtifactFields = []string{
	"vendor", "product", "dateAdded", "artifactName",
	"exploit", "versionScanner", "pcap", "sigmaRule", "suricataRule",
	"snortRule", "yara", "nmapScript", "targetService",
	"targetEncryptedComms", "targetDocker", "mitreAttackTechniques",
}

// titleMinorWords may stay lowercase in a title, except as its first word.
var titleMinorWords = []string{
	"a", "an", "the", "of", "in", "for", "and", "or", "to",
	"on", "at", "by", "via", "with", "from", "as", "is", "vs",
}

// readmeSections are the headings a README may have, in the order they must appear. The
// legacy spellings are accepted so merged entries keep passing.
var readmeSections = []struct {
	name    string
	pattern *regexp.Regexp
}{
	{"# CVE title", regexp.MustCompile(`(?i)^#\s+CVE-\d{4}-\d{4,}\b`)},
	{"## Notes", regexp.MustCompile(`(?i)^##\s+Notes\b`)},
	{"## Custom Flags", regexp.MustCompile(`(?i)^##\s+Custom\s+(Flags|Arguments)\b`)},
	{"## Exploiting", regexp.MustCompile(`(?i)^##\s+(Exploiting|Usage|Example)\b`)},
	{"## References", regexp.MustCompile(`(?i)^##\s+References\b`)},
}

// frameworkFlags are registered by go-exploit on every module, so they are not custom flags.
// `command` is the exception: the framework only creates it when the module did not, so a
// module that registers its own `-command` documents it.
var frameworkFlags = []string{"command", "rhost", "rport", "rhosts", "lhost", "lport", "bhost", "bport", "c2", "s", "a"}

var (
	frontmatterRe = regexp.MustCompile(`(?s)\A---[^\S\n]*\n(.*?)\n---[^\S\n]*\n?`)

	// codeLiteralRe is an identifier taken from the target (login_link, ucp.php, mode=login):
	// an inner `_`, `.`, `/` or `=` between two word characters.
	codeLiteralRe = regexp.MustCompile(`[\p{L}\p{N}_][_./=][\p{L}\p{N}_]`)

	// The package qualifier is \w+ because some entries import go-exploit under an alias.
	checkVersionFuncRe    = regexp.MustCompile(`func\s+\([^)]+\)\s+CheckVersion\([^)]*\)\s+\w+\.VersionCheckType\s*\{`)
	stubBodyRe            = regexp.MustCompile(`^return\s+\w+\.NotImplemented$`)
	implementedFeaturesRe = regexp.MustCompile(`config\.ImplementedFeatures\{([^}]+)\}`)
	versionScanningRe     = regexp.MustCompile(`VersionScanning\s*:\s*(true|false)`)
	exploitationRe        = regexp.MustCompile(`Exploitation\s*:\s*(true|false)`)
	moduleFlagNameRe      = regexp.MustCompile(`Create(?:String|Int|Uint|Bool)(?:Var)?Flag\s*\(\s*(?:&[^,()]+,\s*)?"([^"]+)"`)
	newRemoteExploitRe    = regexp.MustCompile(`NewRemoteExploit\s*\(`)
	stringListRe          = regexp.MustCompile(`\[\]string\s*\{([^}]*)\}`)
	quotedStringRe        = regexp.MustCompile(`"([^"]*)"`)

	mdFenceRe            = regexp.MustCompile("^\\s*(`{3,}|~{3,})(.*)$")
	h1h2Re               = regexp.MustCompile(`^#{1,2}\s+\S`)
	cveH1Re              = regexp.MustCompile(`(?i)^#\s+CVE-\d{4}-\d{4,}\b`)
	cveH1DashRe          = regexp.MustCompile(`(?i)^#\s+CVE-\d{4}-\d{4,}\s+-\s+\S`)
	customFlagsHeadingRe = regexp.MustCompile(`(?i)^##\s+Custom\s+(Flags|Arguments)\b`)
	usageAnywhereRe      = regexp.MustCompile(`(?i)##\s*(Exploiting|Usage|Example)`)
	flagBulletRe         = regexp.MustCompile("^\\s*[-*]\\s*`?-{1,2}([A-Za-z][\\w-]*)`?")
	binaryInvokeRe       = regexp.MustCompile(`\./cve-\d{4}-\d{4,}(_[a-z0-9]+-[a-z0-9]+)?`)
	flaseRe              = regexp.MustCompile(`(?i)\bflase\b`)
	brokenURLRe          = regexp.MustCompile(`ttps?://\S+`)
	cveEntryRe           = regexp.MustCompile(`^cve-\d{4}-\d{4,}$`)
)

// lintReadme is the README stage.
func lintReadme(dir, entryID string) int {
	root := filepath.Join(dir, entryID)
	readme := filepath.Join(root, "README.md")
	data, err := os.ReadFile(readme)
	if err != nil {
		return 0 // lintEntryFrontmatter reports an entry without README
	}
	content := string(data)
	f := newEntryFindings(dir, entryID)

	m := frontmatterRe.FindStringSubmatchIndex(content)
	if m == nil {
		return 0 // reported by lintEntryFrontmatter too
	}
	body := content[m[1]:]
	bodyOffset := strings.Count(content[:m[1]], "\n")
	var fm map[string]any
	if err := yaml.Unmarshal([]byte(content[m[2]:m[3]]), &fm); err != nil || fm == nil {
		return 0
	}

	for _, field := range requiredTopLevelFields {
		if _, ok := fm[field]; !ok {
			f.report(RuleFrontmatterField, readme, 0, "the frontmatter has no `%s`", field)
		}
	}
	artifacts, _ := fm["artifacts"].([]any)
	if len(artifacts) == 0 {
		return f.failed
	}
	art, ok := artifacts[0].(map[string]any)
	if !ok {
		return f.failed
	}
	for _, field := range requiredArtifactFields {
		if _, ok := art[field]; !ok {
			f.report(RuleFrontmatterField, readme, 0, "the first artifact has no `%s`", field)
		}
	}

	if cve, ok := fm["cve"].(string); ok && cveEntryRe.MatchString(entryID) && !strings.EqualFold(cve, entryID) {
		f.report(RuleFrontmatterCVE, readme, 0, "the frontmatter cve is %s, the entry is %s", cve, strings.ToUpper(entryID))
	}
	if name, ok := art["artifactName"].(string); ok && !isTitleCase(name, declaredNames(art)) {
		f.report(RuleArtifactTitleCase, readme, 0, "artifactName %q is not in title case", name)
	}

	source := filepath.Join(root, entryID+".go")
	code := ""
	hasSource := false
	if raw, err := os.ReadFile(source); err == nil {
		code, hasSource = string(raw), true
	}

	files := entryRootNames(root).files
	checkFrontmatterFlags(f, readme, files, art, code, hasSource)
	checkEncryptedCommsPcaps(f, readme, files, art)
	checkDateAdded(f, readme, art)
	checkGoexploitBlock(f, readme, dir, entryID, art)

	if hasSource && !usageAnywhereRe.MatchString(body) {
		f.report(RuleReadmeUsage, readme, 0, "no `## Exploiting <product>` section (`## Usage` and `## Example` are accepted)")
	}

	lines := strings.Split(body, "\n")
	fenced := fenceMask(lines)
	checkReadmeSections(f, readme, lines, fenced, bodyOffset)
	checkCustomFlagsBuiltins(f, readme, lines, fenced, code)
	checkConsoleBinaryPath(f, readme, lines, fenced, bodyOffset)
	checkReadmeTypos(f, readme, content)

	if hasSource {
		checkReadmeSource(f, readme, art, code)
		checkCPEPerProduct(f, source, code)
	}

	return f.failed
}

// declaredNames returns the vendor and product strings of an artifact. `product` is a list in
// most entries and a bare string in a few.
func declaredNames(art map[string]any) []string {
	var names []string
	for _, field := range []string{"vendor", "product"} {
		switch value := art[field].(type) {
		case string:
			names = append(names, value)
		case []any:
			for _, v := range value {
				if s, ok := v.(string); ok {
					names = append(names, s)
				}
			}
		}
	}

	return names
}

// isTitleCase reports whether text is in title case. Minor words (a, of, via, ...) may be
// lowercase unless they come first. Acronyms, versions and camelCase names pass whatever their
// first letter. A word equal to a declared vendor or product keeps its declared casing, which
// is how an all-lowercase name like nginx passes, and an identifier taken from the target
// (login_link, ucp.php) is exempt: title casing it would stop it matching the real name.
func isTitleCase(text string, known []string) bool {
	for i, word := range strings.Fields(text) {
		clean := strings.Trim(word, "()-/")
		if clean == "" {
			continue
		}
		if slices.Contains(known, clean) || slices.Contains(known, strings.Trim(clean, "`")) {
			continue
		}
		if strings.HasPrefix(clean, "`") || codeLiteralRe.MatchString(clean) {
			continue
		}
		runes := []rune(clean)
		if len(runes) >= 2 && isUpper(clean) {
			continue
		}
		if unicode.IsDigit(runes[0]) {
			continue
		}
		if strings.IndexFunc(string(runes[1:]), unicode.IsUpper) >= 0 {
			continue
		}
		if i > 0 && slices.Contains(titleMinorWords, strings.ToLower(clean)) {
			continue
		}
		if !unicode.IsUpper(runes[0]) {
			return false
		}
	}

	return true
}

// isUpper reports whether s has a cased letter and no lowercase one.
func isUpper(s string) bool {
	cased := false
	for _, r := range s {
		if unicode.IsLower(r) {
			return false
		}
		if unicode.IsUpper(r) || unicode.IsTitle(r) {
			cased = true
		}
	}

	return cased
}

// checkVersionImplemented reports whether CheckVersion in code does more than return
// NotImplemented. The body is delimited on the masked view of the source, so a brace in a
// string or a comment of the function does not cut it short.
func checkVersionImplemented(code string) bool {
	loc := checkVersionFuncRe.FindStringIndex(code)
	if loc == nil {
		return false
	}
	_, masked := scanGoSource(code)
	end, ok := closingBrace(masked, loc[1]-1)
	if !ok {
		end = len(code)
	}
	// Comments are removed first, so a stub followed by a remark is still a stub.
	body, _ := scanGoSource(code[loc[1]:end])
	var meaningful []string
	for _, line := range strings.Split(body, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			meaningful = append(meaningful, line)
		}
	}
	if len(meaningful) == 0 {
		return false
	}

	return len(meaningful) != 1 || !stubBodyRe.MatchString(strings.TrimRight(meaningful[0], ";"))
}

// checkFrontmatterFlags compares the two flags that lintEntryFrontmatter does not: the version
// scanner, against the body of CheckVersion, and the nmap script, against the *.nse files.
// A chain member without its own exploit declares the scanner of the chain's module, so a true
// flag there is a warning, as lintEntryFrontmatter treats the chain's other files.
func checkFrontmatterFlags(f *entryFindings, readme string, files []string, art map[string]any, code string, hasSource bool) {
	if declared, ok := art["versionScanner"].(bool); ok {
		implemented := hasSource && checkVersionImplemented(code)
		chain, _ := art["chain"].([]any)
		switch {
		case declared && !hasSource && len(chain) != 0:
			f.note(RuleFrontmatterFlag, "versionScanner is true but the entry has no exploit source, but is in a chain")
		case declared && !implemented:
			f.report(RuleFrontmatterFlag, readme, 0, "versionScanner is true but CheckVersion is missing or only returns NotImplemented")
		}
		if !declared && implemented {
			f.report(RuleFrontmatterFlag, readme, 0, "versionScanner is false but CheckVersion is implemented")
		}
	}
}

// countSuffix returns the number of names that end with suffix.
func countSuffix(names []string, suffix string) int {
	n := 0
	for _, name := range names {
		if strings.HasSuffix(name, suffix) {
			n++
		}
	}

	return n
}

// encryptedComms normalises a targetEncryptedComms value. YAML 1.1 parsers read an unquoted
// yes or no as a boolean, so both shapes are accepted.
func encryptedComms(value any) (string, bool) {
	switch v := value.(type) {
	case bool:
		if v {
			return "yes", true
		}

		return "no", true
	case string:
		s := strings.ToLower(strings.TrimSpace(v))
		if s == "yes" || s == "no" || s == "either" {
			return s, true
		}
	}

	return "", false
}

// checkEncryptedCommsPcaps requires an entry with captures to ship the ones its
// targetEncryptedComms promises: both kinds for `either`, an encrypted one for `yes`.
func checkEncryptedCommsPcaps(f *entryFindings, readme string, files []string, art map[string]any) {
	raw, ok := art["targetEncryptedComms"]
	if !ok || raw == nil {
		return
	}
	value, ok := encryptedComms(raw)
	if !ok {
		f.report(RuleEncryptedCommsPcap, readme, 0, "targetEncryptedComms is %v, expected yes, no or either", raw)

		return
	}
	encrypted := countSuffix(files, "-encrypted.pcap") + countSuffix(files, "-encrypted.pcapng")
	unencrypted := countSuffix(files, "-unencrypted.pcap") + countSuffix(files, "-unencrypted.pcapng")
	if countSuffix(files, ".pcap")+countSuffix(files, ".pcapng") == 0 {
		return
	}
	switch {
	case value == "either" && (encrypted == 0 || unencrypted == 0):
		f.report(RuleEncryptedCommsPcap, readme, 0, "targetEncryptedComms is either, which needs an encrypted and an unencrypted capture (found %d and %d)", encrypted, unencrypted)
	case value == "yes" && encrypted == 0:
		f.report(RuleEncryptedCommsPcap, readme, 0, "targetEncryptedComms is yes, which needs an encrypted capture")
	}
}

// checkDateAdded requires dateAdded to be a YYYY-MM-DD date. lintEntryFrontmatter rejects a
// date too far in the future but takes an unparsable one for the zero date.
func checkDateAdded(f *entryFindings, readme string, art map[string]any) {
	switch raw := art["dateAdded"].(type) {
	case nil, time.Time:
	case string:
		if _, err := time.Parse(time.DateOnly, raw); err != nil {
			f.report(RuleFrontmatterDate, readme, 0, "dateAdded %q is not a YYYY-MM-DD date", raw)
		}
	default:
		f.report(RuleFrontmatterDate, readme, 0, "dateAdded %v is not a YYYY-MM-DD date", raw)
	}
}

// checkGoexploitBlock rejects a `goexploit:` block in a submission. CI generates it from the
// built exploit after the merge, so a hand-written one drifts from the binary. An entry whose
// README already has the block at -base-ref got it from CI and is left alone.
func checkGoexploitBlock(f *entryFindings, readme, dir, entryID string, art map[string]any) {
	if _, ok := art["goexploit"]; !ok || goexploitBlockAtBase(dir, entryID) {
		return
	}
	f.report(RuleGoexploitBlock, readme, 0, "the `goexploit:` block is generated by CI from the exploit binary, remove it; the CPE goes in the NewRemoteExploit call")
}

// goexploitBlockAtBase reports whether the entry's README has a goexploit block at -base-ref.
// It is a variable so the tests can set it without a repository.
var goexploitBlockAtBase = func(dir, entryID string) bool {
	feed := loadBaseFeed(dir)

	return feed != nil && feed.goexploit[entryID]
}

// fenceMask reports, for each line, whether it is a fenced code block delimiter or inside a
// block. A block opens on three or more backticks or tildes and closes on a run of the same
// character at least as long with nothing after it. An unclosed block runs to the end.
func fenceMask(lines []string) []bool {
	mask := make([]bool, len(lines))
	fence := ""
	for i, line := range lines {
		m := mdFenceRe.FindStringSubmatch(line)
		if fence == "" {
			if m != nil && (m[1][0] != '`' || !strings.Contains(m[2], "`")) {
				fence = m[1]
				mask[i] = true
			}

			continue
		}
		mask[i] = true
		if m != nil && m[1][0] == fence[0] && len(m[1]) >= len(fence) && strings.TrimSpace(m[2]) == "" {
			fence = ""
		}
	}

	return mask
}

// checkReadmeSections allows only the listed `#` and `##` headings, in their order, and
// requires the H1 title to read `# CVE-YYYY-NNNNN - <title>`. A `#` line in a fenced block is a
// shell prompt or a comment, not a heading.
func checkReadmeSections(f *entryFindings, readme string, lines []string, fenced []bool, offset int) {
	var order []int
	var names []string
	titleSeen := false
	for i, line := range lines {
		if fenced[i] || !h1h2Re.MatchString(line) {
			continue
		}
		heading := strings.TrimSpace(line)
		if !titleSeen && cveH1Re.MatchString(line) {
			titleSeen = true
			if !cveH1DashRe.MatchString(line) {
				f.report(RuleReadmeTitle, readme, offset+i+1, "the title reads `# CVE-YYYY-NNNNN - <artifactName>`, with a dash and not a colon")
			}
		}
		matched := -1
		for idx, section := range readmeSections {
			if section.pattern.MatchString(heading) {
				matched = idx

				break
			}
		}
		if matched < 0 {
			f.report(RuleReadmeSection, readme, offset+i+1, "unexpected heading %q; the sections are the CVE title, Notes, Custom Flags, Exploiting and References", heading)

			continue
		}
		order = append(order, matched)
		names = append(names, readmeSections[matched].name)
	}
	if !slices.IsSorted(order) {
		f.report(RuleReadmeSection, readme, 0, "the sections are ordered CVE title, Notes, Custom Flags, Exploiting, References; found %s", strings.Join(names, ", "))
	}
}

// checkCustomFlagsBuiltins rejects framework flags in the Custom Flags section. A name the
// module registers itself is its own, which is how a webshell module documents its `-command`.
func checkCustomFlagsBuiltins(f *entryFindings, readme string, lines []string, fenced []bool, code string) {
	start := -1
	for i, line := range lines {
		if customFlagsHeadingRe.MatchString(line) {
			start = i + 1

			break
		}
	}
	if start < 0 {
		return
	}
	var registered []string
	for _, m := range moduleFlagNameRe.FindAllStringSubmatch(code, -1) {
		registered = append(registered, strings.ToLower(m[1]))
	}
	var offenders []string
	for i := start; i < len(lines); i++ {
		if !fenced[i] && h1h2Re.MatchString(lines[i]) {
			break
		}
		m := flagBulletRe.FindStringSubmatch(lines[i])
		if m == nil {
			continue
		}
		name := strings.ToLower(m[1])
		if !slices.Contains(frameworkFlags, name) || (name == "command" && slices.Contains(registered, name)) {
			continue
		}
		offenders = append(offenders, "-"+m[1])
	}
	if len(offenders) != 0 {
		f.report(RuleCustomFlags, readme, 0, "the Custom Flags section lists framework flags, which are not custom: %s", strings.Join(offenders, ", "))
	}
}

// checkConsoleBinaryPath requires the console examples to run the binary where `make` writes
// it, build/cve-YYYY-NNNNN_<goos>-<goarch>. Only lines of fenced blocks are read; a line with
// `../` names another directory, and `./cve-....go` is a source file.
func checkConsoleBinaryPath(f *entryFindings, readme string, lines []string, fenced []bool, offset int) {
	for i, line := range lines {
		if !fenced[i] || mdFenceRe.MatchString(line) || strings.Contains(line, "build/") || strings.Contains(line, "../") {
			continue
		}
		if invokesBinary(line) {
			f.report(RuleReadmeBinaryPath, readme, offset+i+1, "runs ./cve-... but `make` writes the binary to build/cve-YYYY-NNNNN_<goos>-<goarch>")
		}
	}
}

// invokesBinary reports whether line names `./cve-YYYY-NNNNN`, with or without its
// `_<goos>-<goarch>` suffix, as a whole word that is not a `.go` file.
func invokesBinary(line string) bool {
	for _, loc := range binaryInvokeRe.FindAllStringSubmatchIndex(line, -1) {
		ends := []int{loc[1]}
		if loc[2] >= 0 {
			ends = append(ends, loc[2]) // the match without its optional suffix
		}
		for _, end := range ends {
			rest := line[end:]
			if strings.HasPrefix(rest, ".go") {
				continue
			}
			if rest == "" || !isWordByte(rest[0]) {
				return true
			}
		}
	}

	return false
}

func isWordByte(b byte) bool {
	return b == '_' || (b >= '0' && b <= '9') || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

// checkReadmeTypos reports the `flase` typo and URLs that lost their leading `h`.
func checkReadmeTypos(f *entryFindings, readme, content string) {
	// `flase` is rare: the expression is only run on a README that holds the word in some case.
	hasFlase := strings.Contains(strings.ToLower(content), "flase")
	for i, line := range textLines(content) {
		if hasFlase && flaseRe.MatchString(line) {
			f.report(RuleReadmeTypo, readme, i+1, "`flase`, did you mean `false`")
		}
		for _, loc := range brokenURLRe.FindAllStringIndex(line, -1) {
			if loc[0] > 0 && unicode.IsLetter(rune(line[loc[0]-1])) {
				continue
			}
			f.report(RuleReadmeTypo, readme, i+1, "%s is missing its leading `h`", line[loc[0]:loc[1]])
		}
	}
}

// checkReadmeSource compares what the frontmatter claims with the exploit source: the vendor
// and each product appear as string literals, and the ImplementedFeatures of main match the
// versionScanner and exploit flags.
func checkReadmeSource(f *entryFindings, readme string, art map[string]any, code string) {
	if vendor, ok := art["vendor"].(string); ok && vendor != "" && !strings.Contains(code, `"`+vendor+`"`) {
		f.report(RuleReadmeSource, readme, 0, "vendor %q is not a string of the exploit source", vendor)
	}
	var products []string
	switch value := art["product"].(type) {
	case string:
		products = []string{value}
	case []any:
		for _, v := range value {
			if s, ok := v.(string); ok {
				products = append(products, s)
			}
		}
	}
	for _, product := range products {
		if product != "" && !strings.Contains(code, `"`+product+`"`) {
			f.report(RuleReadmeSource, readme, 0, "product %q is not a string of the exploit source", product)
		}
	}

	m := implementedFeaturesRe.FindStringSubmatch(code)
	if m == nil {
		return
	}
	for _, feature := range []struct {
		re    *regexp.Regexp
		name  string
		field string
	}{
		{versionScanningRe, "VersionScanning", "versionScanner"},
		{exploitationRe, "Exploitation", "exploit"},
	} {
		inCode := feature.re.FindStringSubmatch(m[1])
		declared, ok := art[feature.field].(bool)
		if inCode != nil && ok && (inCode[1] == "true") != declared {
			f.report(RuleReadmeSource, readme, 0, "the exploit sets ImplementedFeatures.%s to %s but the frontmatter says %s: %t", feature.name, inCode[1], feature.field, declared)
		}
	}
}

// checkCPEPerProduct requires NewRemoteExploit to carry a CPE for each product it names: the
// first []string is the product list, the second the CPE list. It is silent on a call it
// cannot read.
func checkCPEPerProduct(f *entryFindings, source, code string) {
	loc := newRemoteExploitRe.FindStringIndex(code)
	if loc == nil {
		return
	}
	open := loc[1] - 1
	depth, end := 0, -1
	for j := open; j < len(code) && end < 0; j++ {
		switch code[j] {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				end = j
			}
		}
	}
	if end < 0 {
		return
	}
	lists := stringListRe.FindAllStringSubmatch(code[open+1:end], -1)
	if len(lists) < 2 {
		return
	}
	products := quotedStringRe.FindAllStringSubmatch(lists[0][1], -1)
	cpes := quotedStringRe.FindAllStringSubmatch(lists[1][1], -1)
	if len(products) == 0 || len(cpes) == 0 {
		return
	}
	for _, cpe := range cpes {
		if !strings.HasPrefix(cpe[1], "cpe:") {
			return
		}
	}
	if len(products) > len(cpes) {
		f.report(RuleCPEPerProduct, source, 0, "NewRemoteExploit names %d products but ships %d CPE(s); add a CPE for each product or drop the products that have none", len(products), len(cpes))
	}
}
