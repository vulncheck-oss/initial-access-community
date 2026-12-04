package main

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

// The style checks are the `style` group of the validate_package tool (vc-iai ship skill),
// ported so the PR gate and the pre-PR validator report the same findings. They are the
// mechanically decidable rules of the style-dev skill that the custom golangci-lint plugin does
// not cover, and they read the top-level `<entry>.go`.
//
// Like validate_package they match the source with regular expressions, not with a parser, so
// the two tools agree on every entry. Each check stays silent on a shape it cannot read: a
// false positive that blocks a PR costs more than the rule saves.
const (
	// RuleStatusCodeLiteral identifies a status code compared with a bare integer.
	RuleStatusCodeLiteral = "vc-status-code-literal"
	// RuleEncodingBinary identifies an import of encoding/binary.
	RuleEncodingBinary = "vc-encoding-binary"
	// RuleBase64Encode identifies base64 encoding done with the standard library.
	RuleBase64Encode = "vc-base64-encode"
	// RuleHeaderLoop identifies a hand-written loop that sets request headers.
	RuleHeaderLoop = "vc-header-loop"
	// RuleErrorReturn identifies a helper that returns an error.
	RuleErrorReturn = "vc-error-return"
	// RuleQuietScan identifies visible output in ValidateTarget or CheckVersion.
	RuleQuietScan = "vc-quiet-scan"
	// RuleCommentContraction identifies a contraction written without its apostrophe.
	RuleCommentContraction = "vc-comment-contraction"
	// RuleFlagDescription identifies a flag description that starts in lower case.
	RuleFlagDescription = "vc-flag-description"
	// RuleFlagDocumented identifies a registered flag the README does not document.
	RuleFlagDocumented = "vc-flag-documented"
)

// stdlibInterfaceMethods have a signature imposed by a standard library interface, so their
// error result is not a choice of the module.
var stdlibInterfaceMethods = []string{"Close", "Error", "MarshalJSON", "Read", "RoundTrip", "UnmarshalJSON", "Write"}

// quietFuncs run once per scanned host and the framework already logs their start and their
// outcome, so a line at a visible level duplicates it.
var quietFuncs = []string{"ValidateTarget", "CheckVersion"}

// methodDeclRes holds, for each name of quietFuncs, the expression that matches the
// declaration of that method up to the brace that opens its body.
var methodDeclRes = func() map[string]*regexp.Regexp {
	res := map[string]*regexp.Regexp{}
	for _, name := range quietFuncs {
		res[name] = regexp.MustCompile(`func\s*\([^)]*\)\s*` + regexp.QuoteMeta(name) + `\s*\([^)]*\)[^{]*\{`)
	}

	return res
}()

// contractions are written without their apostrophe. Each one is always a typo: `lets` and
// `its` are left out because they are also correct words.
var contractions = []string{
	"doesnt", "dont", "wont", "cant", "isnt", "arent", "wasnt", "werent", "didnt", "hasnt",
	"havent", "hadnt", "couldnt", "shouldnt", "wouldnt", "theres", "wouldve", "couldve", "shouldve",
}

var (
	// A StatusCode selector on one side and a bare three-digit literal on the other, so
	// `code != 0` and `len(x) == 200` are not matched.
	statusCodeLiteralRe = regexp.MustCompile(`\.StatusCode\s*(?:!=|==)\s*(\d{3})\b|\b(\d{3})\s*(?:!=|==)\s*[\w.]*\.StatusCode\b`)
	encodingBinaryRe    = regexp.MustCompile(`(?m)^\s*(?:[\w.]+\s+)?"encoding/binary"`)
	base64EncodeRe      = regexp.MustCompile(`\bbase64\.StdEncoding\.EncodeToString\s*\(`)
	// The groups are the loop variables and the arguments of Header.Set, which must be the same.
	headerLoopRe = regexp.MustCompile(`for\s+(\w+)\s*,\s*(\w+)\s*:?=\s*range\s+\w+\s*\{\s*[\w.]*\.Header\.Set\(\s*(\w+)\s*,\s*(\w+)\s*\)\s*\}`)
	// A func declaration: group 1 is the name, group 2 the result list.
	funcDeclRe = regexp.MustCompile(`(?m)^func\s+(?:\([^)]*\)\s*)?(\w+)\s*\((?:[^()]|\([^()]*\))*\)\s*(\([^)]*\)|[\w.\[\]*]+)\s*\{`)

	noisyOutputRe = regexp.MustCompile(`\boutput\.Printf?(Status|Success|Warn)\b`)

	contractionRe = regexp.MustCompile(`(?i)\b(` + strings.Join(contractions, "|") + `)\b`)
	lineCommentRe = regexp.MustCompile(`(?m)//(.*)$`)

	createFlagRe = regexp.MustCompile(`(?m)\.Create(?:String|Int|Uint|Bool)(?:Var)?Flag\s*\(([^;]*?)\)\s*$`)
	goStringRe   = regexp.MustCompile(`"((?:[^"\\]|\\.)*)"`)
	bulletRe     = regexp.MustCompile(`^\s*[-*]\s`)
)

// lintStyle is the style stage.
func lintStyle(dir, entryID string) int {
	root := filepath.Join(dir, entryID)
	source := filepath.Join(root, entryID+".go")
	data, err := os.ReadFile(source)
	if err != nil {
		return 0 // no exploit source: every rule here is about it
	}
	raw := string(data)
	code, masked := scanGoSource(raw)
	f := newEntryFindings(dir, entryID)

	// Each expression below is only run on a source that holds the literal text it needs: most
	// sources have none of these, and a string search is far cheaper than the expression.
	for _, loc := range findAllIfContains(statusCodeLiteralRe, code, ".StatusCode") {
		literal := ""
		if loc[2] >= 0 {
			literal = code[loc[2]:loc[3]]
		} else {
			literal = code[loc[4]:loc[5]]
		}
		f.report(RuleStatusCodeLiteral, source, lineOf(code, loc[0]), "StatusCode compared with %s, use the net/http constants (http.StatusOK, http.StatusNotFound, ...)", literal)
	}
	for _, loc := range findAllIfContains(encodingBinaryRe, code, `"encoding/binary"`) {
		f.report(RuleEncodingBinary, source, lineOf(code, importLine(code, loc)), "imports encoding/binary, pack integers with transform.PackLittleInt* / PackBigInt*")
	}
	for _, loc := range findAllIfContains(base64EncodeRe, code, "base64.StdEncoding.EncodeToString") {
		f.report(RuleBase64Encode, source, lineOf(code, loc[0]), "base64.StdEncoding.EncodeToString, use transform.EncodeBase64 (decoding may keep the standard library)")
	}
	for _, m := range findAllIfContains(headerLoopRe, code, ".Header.Set(") {
		if code[m[2]:m[3]] == code[m[6]:m[7]] && code[m[4]:m[5]] == code[m[8]:m[9]] {
			f.report(RuleHeaderLoop, source, lineOf(code, m[0]), "hand-written header loop, use protocol.SetRequestHeaders(req, headers)")
		}
	}
	for _, m := range findAllIfContains(funcDeclRe, code, "error") {
		name, results := code[m[2]:m[3]], code[m[4]:m[5]]
		if !slices.Contains(stdlibInterfaceMethods, name) && returnsError(results) {
			f.report(RuleErrorReturn, source, lineOf(code, m[0]), "func %s returns an error; return (value, bool) and report the error with output.PrintError before returning", name)
		}
	}
	for _, fn := range quietFuncs {
		body, offset, ok := funcBody(masked, fn)
		if !ok {
			continue
		}
		for _, loc := range noisyOutputRe.FindAllStringIndex(body, -1) {
			f.report(RuleQuietScan, source, lineOf(masked, offset+loc[0]), "%s in %s: the framework already logs this function on every host, use output.PrintDebug or drop the line", body[loc[0]:loc[1]], fn)
		}
	}
	var comments [][]int
	if hasContraction(raw) {
		comments = lineCommentRe.FindAllStringSubmatchIndex(raw, -1)
	}
	for _, m := range comments {
		if word := contractionRe.FindString(raw[m[2]:m[3]]); word != "" {
			f.report(RuleCommentContraction, source, lineOf(raw, m[0]), "%q is spelled %s'%s", word, word[:len(word)-1], word[len(word)-1:])
		}
	}

	flags := declaredFlags(code)
	if len(flags) == 0 {
		return f.failed
	}
	for _, flag := range flags {
		if startsLower(flag.usage) {
			f.report(RuleFlagDescription, source, 0, "the description of -%s starts in lower case: %q", flag.name, flag.usage)
		}
	}

	readme := filepath.Join(root, "README.md")
	content, err := os.ReadFile(readme)
	if err != nil {
		return f.failed
	}
	body := string(content)
	if m := frontmatterRe.FindStringIndex(body); m != nil {
		body = body[m[1]:]
	}
	section, ok := customFlagsSection(body)
	if !ok {
		f.report(RuleFlagDocumented, readme, 0, "the exploit registers flags but the README has no `## Custom Flags` section: %s", flagNames(flags))

		return f.failed
	}
	text := strings.Join(section, "\n")
	var missing []customFlag
	for _, flag := range flags {
		if !strings.Contains(text, "-"+flag.name) {
			missing = append(missing, flag)
		}
	}
	if len(missing) != 0 {
		f.report(RuleFlagDocumented, readme, 0, "flags registered by the exploit are not under `## Custom Flags`: %s", flagNames(missing))
	}
	for _, line := range section {
		if !bulletRe.MatchString(line) {
			continue
		}
		// A description that opens with something else than a letter gives no case signal.
		if _, desc, found := strings.Cut(line, " - "); found && startsLower(strings.TrimSpace(desc)) {
			f.report(RuleFlagDescription, readme, 0, "the description of a flag starts in lower case: %s", strings.TrimSpace(line))
		}
	}

	return f.failed
}

// findAllIfContains returns the matches of re in text, with their submatches, or nothing when
// text does not hold literal, a string every match of re contains.
func findAllIfContains(re *regexp.Regexp, text, literal string) [][]int {
	if !strings.Contains(text, literal) {
		return nil
	}

	return re.FindAllStringSubmatchIndex(text, -1)
}

// hasContraction reports whether text holds one of the words of contractionRe, in any case and
// anywhere, so the comments of a source without any are not searched.
func hasContraction(text string) bool {
	lower := strings.ToLower(text)
	for _, word := range contractions {
		if strings.Contains(lower, word) {
			return true
		}
	}

	return false
}

// importLine returns the offset of the import path in a match of encodingBinaryRe, which
// starts at the beginning of the line and may span the blank lines before it.
func importLine(code string, loc []int) int {
	return loc[0] + strings.Index(code[loc[0]:loc[1]], `"encoding/binary"`)
}

// lineOf returns the 1-based line of an offset.
func lineOf(text string, offset int) int {
	return strings.Count(text[:offset], "\n") + 1
}

// startsLower reports whether s starts with a lowercase letter.
func startsLower(s string) bool {
	for _, r := range s {
		return unicode.IsLower(r)
	}

	return false
}

// returnsError reports whether a result list, bare or in parentheses, has an error.
func returnsError(results string) bool {
	for _, part := range strings.Split(strings.Trim(results, "()"), ",") {
		part = strings.TrimSpace(part)
		if part == "error" || strings.HasSuffix(part, " error") {
			return true
		}
	}

	return false
}

// literalEnd returns the offset just past the string or rune literal that opens at start. A
// raw string runs to the next backtick. The other forms honour `\` escapes and cannot hold a
// newline, so an unterminated one ends at the line break.
func literalEnd(code string, start int) int {
	quote := code[start]
	for i := start + 1; i < len(code); {
		switch ch := code[i]; {
		case ch == quote:
			return i + 1
		case quote == '`':
			i++
		case ch == '\n':
			return i
		case ch == '\\':
			i += 2
		default:
			i++
		}
	}

	return len(code)
}

// blank returns text with everything but its newlines replaced by spaces.
func blank(text string) string {
	out := []byte(text)
	for i, b := range out {
		if b != '\n' {
			out[i] = ' '
		}
	}

	return string(out)
}

// scanGoSource returns two views of Go source. stripped has the comments removed and the
// literals intact, for the checks that match Go syntax. masked has the comments and the whole
// text of every literal replaced by spaces, so counting braces over it cannot be thrown by
// punctuation that is data. Both keep every newline at its offset, so a line number taken from
// either view is the line of the file.
//
// One pass builds both because they must agree on where a comment starts: a `//` in a literal
// is not a comment and a quote in a comment does not open a literal.
func scanGoSource(code string) (string, string) {
	var stripped, masked strings.Builder
	for i := 0; i < len(code); {
		var end int
		switch {
		case strings.HasPrefix(code[i:], "//"):
			end = strings.IndexByte(code[i:], '\n')
			if end < 0 {
				end = len(code)
			} else {
				end += i
			}
		case strings.HasPrefix(code[i:], "/*"):
			end = strings.Index(code[i+2:], "*/")
			if end < 0 {
				end = len(code)
			} else {
				end += i + 4
			}
		case code[i] == '"' || code[i] == '`' || code[i] == '\'':
			end = literalEnd(code, i)
			stripped.WriteString(code[i:end])
			masked.WriteString(blank(code[i:end]))
			i = end

			continue
		default:
			stripped.WriteByte(code[i])
			masked.WriteByte(code[i])
			i++

			continue
		}
		// a comment: only its newlines stay in stripped
		stripped.WriteString(strings.Repeat("\n", strings.Count(code[i:end], "\n")))
		masked.WriteString(blank(code[i:end]))
		i = end
	}

	return stripped.String(), masked.String()
}

// funcBody returns the body of the method name, one of quietFuncs, in the masked view, and the
// offset of the body. A body that never closes is not returned.
func funcBody(masked, name string) (string, int, bool) {
	re, ok := methodDeclRes[name]
	if !ok {
		return "", 0, false
	}
	loc := re.FindStringIndex(masked)
	if loc == nil {
		return "", 0, false
	}
	end, ok := closingBrace(masked, loc[1]-1)
	if !ok {
		return "", 0, false
	}

	return masked[loc[1]:end], loc[1], true
}

// closingBrace returns the offset of the brace that closes the one at open. masked is the view
// of scanGoSource in which comments and literals are blanked, so a brace that is data is not
// counted.
func closingBrace(masked string, open int) (int, bool) {
	depth := 0
	for i := open; i < len(masked); i++ {
		switch masked[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return i, true
			}
		}
	}

	return 0, false
}

// customFlag is a flag the exploit registers with one of the Create*Flag calls.
type customFlag struct {
	name  string
	usage string
}

// declaredFlags returns the flags registered in code. The name is the first string literal of
// the call, which follows the pointer in the Var forms, and the usage is the last.
func declaredFlags(code string) []customFlag {
	var flags []customFlag
	for _, m := range createFlagRe.FindAllStringSubmatch(code, -1) {
		literals := goStringRe.FindAllStringSubmatch(m[1], -1)
		if len(literals) >= 2 {
			flags = append(flags, customFlag{literals[0][1], literals[len(literals)-1][1]})
		}
	}

	return flags
}

func flagNames(flags []customFlag) string {
	names := make([]string, len(flags))
	for i, flag := range flags {
		names[i] = "-" + flag.name
	}

	return strings.Join(names, ", ")
}

// customFlagsSection returns the lines below the `## Custom Flags` heading, up to the next
// `#` or `##` heading outside a fenced block.
func customFlagsSection(body string) ([]string, bool) {
	lines := strings.Split(body, "\n")
	start := -1
	for i, line := range lines {
		if customFlagsHeadingRe.MatchString(line) {
			start = i + 1

			break
		}
	}
	if start < 0 {
		return nil, false
	}
	fenced := fenceMask(lines)
	end := len(lines)
	for i := start; i < len(lines); i++ {
		if !fenced[i] && h1h2Re.MatchString(lines[i]) {
			end = i

			break
		}
	}

	return lines[start:end], true
}
