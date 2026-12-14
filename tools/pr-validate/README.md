# pr-validate

The pull request validator for feed entries. It checks each entry's README frontmatter against its files, the target `docker-compose.yml` (of the entry root and of every module subfolder), the pcaps, the `go.mod` module path, the entry's structure, README, code style and file hygiene, the IDS rule files and, for reverse-shell exploits, the evidence that a shell was caught. This document covers the structure, hygiene, README and style checks, the rule files and the shell evidence.

`.github/workflows/pr-gate.yml` runs it on every entry a PR touches, inside the ia-feed-builder image, which has Suricata and Snort:

```sh
cd tools/pr-validate
go run . -dir ../../feed/ -base-ref HEAD~1 -entry-id cve-2026-0001
```

In CI, HEAD is the PR merge commit, so `HEAD~1` is the base branch. To run it locally, compare with the branch you will merge into, and skip the pcap replay unless both engines are installed:

```sh
go run . -dir ../../feed/ -offline -skip-rule-match -base-ref origin/main -entry-id cve-2026-0001
```

Findings are logged as `ERROR: <ENTRY> - <message>` or `WARN: <ENTRY> - <message>`. Rule findings end in `[<check-id>]` and start with the file's `path:line:column`. Any error fails the run.

## PCAPs

Captures must use Ethernet framing and non-loopback IP endpoints. The `pcap-loopback-address` check rejects IPv4 `127.0.0.0/8` and IPv6 `::1` traffic; rewrite lab captures with `tools/pkt-rewrite.py` before committing them.

## Structure and hygiene

These two stages are the `structure` and `hygiene` groups of `validate_package` (the pre-PR validator of the vc-iai `ship` skill), so the gate and the validator report the same findings. They are in `structure.go` and `hygiene.go`. The structure checks look at the entry directory itself, sub-packages keep their own layout.

| Check | Level | Rule |
|---|---|---|
| `vc-required-file` | error | an entry with a top-level `<entry>.go` ships a `Dockerfile`, a `Makefile`, a `go.mod` and a `go.sum` |
| `vc-single-go-file` | error | the entry directory holds one `.go` file, `<entry>.go`, plus the shared `verification.go` and `reverse_shell.go` |
| `vc-detection-asset` | error | an entry without Go source ships a rule file or a capture, unless its `related:` or `chain:` links the CVE that carries the exploit |
| `vc-file-name` | error | a `.snort.rule` or `.yara` file in the entry directory is named `<entry>.snort.rule` / `<entry>.yara` |
| `vc-yara-scan-target` | error | every YARA file names what it scans in a `file = "..."` meta; when that is `var/log/syslog`, the capture ships with the entry |
| `vc-target-dir` | error | the target directory is named `target-<entry>` and has a `README.md` |
| `vc-target-readme` | error | the target README does not `cd` into its own directory, and a documented `docker compose build` has a `build:` section to build |
| `vc-compose-image-tag` | error | every service image of the target compose file has a digest or a tag other than `latest` |
| `vc-pcap-name` | error | captures in the entry directory are named `NN-(exploited\|exploit-attempt)-(un)encrypted.pcap` (or `.pcapng`), numbered from `00` without a gap for each status and encryption |
| `vc-stale-file` | error | no compiled `<entry>` binary, `build/` directory, `*.results.txt`, `capture_*.py`, `test_*.py` or `*.pyc` in the entry directory |
| `vc-trailing-whitespace` | error | no line of a text file ends in five or more whitespace characters |
| `vc-final-newline` | error | every text file that is not empty ends with a newline |
| `vc-ai-glyph` | error | no em dash, horizontal bar or unicode arrow in a text file |
| `vc-dockerfile-noop-sed` | error | no `sed` in a Dockerfile replaces a string with itself |

Text files are the `.go`, `.mod`, `.sum`, `.md`, `.rule`, `.yara`, `.yaml`, `.yml`, `.toml`, `.json`, `.txt`, `.sh` and `.py` files, `Makefile` and `Dockerfile`, outside hidden, `build` and `vendor` directories. A symlink is not read. `vc-trailing-whitespace` and `vc-ai-glyph` stop at 30 findings for one entry.

Six points differ from `validate_package` on purpose:
- an entry whose Go source is in sub-packages needs no top-level detection asset;
- `.pcapng` captures follow the naming rule and count for `vc-encrypted-comms-pcap`, like `.pcap` ones;
- an image behind a registry port (`registry:5000/image`) counts as untagged;
- a missing `Custom Flags` section is reported once, as `vc-flag-documented`, where `validate_package` reports it in its `readme` group and again in its `style` group;
- `vc-2025-1` and the other entries that are not named after a CVE are checked;
- the body of `CheckVersion` is delimited with comments and string literals blanked, and its comments are removed before it is compared with a stub, so a brace in a string or a remark after `return exploit.NotImplemented` does not change the result. No entry of the feed is affected.

## README

This stage is the `readme` group of `validate_package`, in `readme.go`. Like it, the stage reads the first artifact of the frontmatter and the top-level `<entry>.go`. The comparisons of the frontmatter flags with the rule files, the captures and the target directory were already made by the frontmatter stage.

| Check | Level | Rule |
|---|---|---|
| `vc-frontmatter-field` | error | the frontmatter has `id`, `cve` and `artifacts`, and the first artifact has every field of the schema |
| `vc-frontmatter-cve` | error | the frontmatter `cve` is the entry's |
| `vc-frontmatter-date` | error | `dateAdded` is a `YYYY-MM-DD` date |
| `vc-artifact-title-case` | error | `artifactName` is in title case; minor words, acronyms, camelCase names, the declared vendor and products, and identifiers of the target (`login_link`, `ucp.php`) keep their casing |
| `vc-frontmatter-flag` | error | `versionScanner` matches whether `CheckVersion` does more than return `NotImplemented`, and `nmapScript` matches the `*.nse` files |
| `vc-encrypted-comms-pcap` | error | an entry with captures (`.pcap` or `.pcapng`) ships both kinds when `targetEncryptedComms` is `either`, and an encrypted one when it is `yes` |
| `vc-goexploit-block` | error | no `goexploit:` block in the frontmatter of a submission: CI generates it after the merge. An entry whose README has the block at `-base-ref` is not reported |
| `vc-readme-title` | error | the title reads `# CVE-YYYY-NNNNN - <artifactName>` |
| `vc-readme-section` | error | the `#` and `##` headings are the CVE title, `Notes`, `Custom Flags`, `Exploiting ...` and `References`, in that order (`Custom Arguments`, `Usage` and `Example` are accepted) |
| `vc-readme-usage` | error | the README of an entry with an exploit has an `Exploiting` section |
| `vc-readme-custom-flags` | error | the `Custom Flags` section lists no framework flag (`-rhost`, `-lport`, `-c2`, ...; `-command` only when the module registers it). A missing section is reported by `vc-flag-documented` |
| `vc-readme-binary-path` | error | console examples run `./build/cve-YYYY-NNNNN_<goos>-<goarch>`, where `make` writes the binary |
| `vc-readme-typo` | error | no `flase`, no URL that lost its leading `h` |
| `vc-readme-source` | error | the vendor and each product of the frontmatter are strings of the exploit source, and its `ImplementedFeatures` match `versionScanner` and `exploit` |
| `vc-cpe-per-product` | error | `NewRemoteExploit` carries a CPE for each product it names |

## Style and go.mod

The style stage is the `style` group of `validate_package`, in `style.go`: the mechanically decidable rules of the vc-iai `style-dev` skill that the custom golangci-lint plugin does not cover. It reads the top-level `<entry>.go` and matches it with regular expressions, as `validate_package` does, so both tools agree on every entry. Comments are removed first, string literals are not.

| Check | Level | Rule (style-dev §) |
|---|---|---|
| `vc-status-code-literal` | error | `StatusCode` is compared with the `net/http` constants, not with a bare integer (§27) |
| `vc-encoding-binary` | error | no `encoding/binary` import; integers are packed with `transform.PackLittleInt*` / `PackBigInt*` (§27) |
| `vc-base64-encode` | error | no `base64.StdEncoding.EncodeToString`; use `transform.EncodeBase64` (§27) |
| `vc-header-loop` | error | no `for k, v := range headers { req.Header.Set(k, v) }`; use `protocol.SetRequestHeaders` (§17) |
| `vc-error-return` | error | a function does not return an `error`, it returns `(value, bool)`; `Close`, `Error`, `MarshalJSON`, `Read`, `RoundTrip`, `UnmarshalJSON` and `Write` are exempt (§1) |
| `vc-quiet-scan` | error | `ValidateTarget` and `CheckVersion` do not call `output.Print[f]Status`, `Success` or `Warn` (§4) |
| `vc-comment-contraction` | error | a `//` comment spells contractions with their apostrophe (§7) |
| `vc-flag-description` | error | the description of a registered flag, and of a `Custom Flags` bullet, starts with a capital (§15) |
| `vc-flag-documented` | error | every flag registered with a `Create*Flag` call is under `## Custom Flags` (§15) |

The `go.mod` of an entry with a top-level `<entry>.go` is checked in `gomod.go`. This is the `go.mod` part of the `code` group; the build and the lint of that group are separate CI jobs.

| Check | Level | Rule |
|---|---|---|
| `vc-gomod-replace` | error | no `replace` directive |
| `vc-gomod-go-exploit` | error | the module requires `github.com/vulncheck-oss/go-exploit` |
| `vc-gomod-baseline` | error | go-exploit is not older than the newest version another entry of the feed requires |

## New and existing entries

The structure, hygiene, README, style and `go.mod` content checks are newer than most of the feed. With `-base-ref`, an entry whose README exists at the ref predates them and its findings are logged as `WARN`, so touching an old entry does not force a rewrite of it. An entry the PR adds gets errors. Without `-base-ref`, which is how one entry is checked before a PR, every finding is an error.

## Flags

| Flag | Default | Use |
|---|---|---|
| `-dir` | `./feed` | the feed directory |
| `-entry-id` | all entries | an entry to validate; repeatable |
| `-offline` | false | skip the online Docker image platform check |
| `-skip-rule-match` | false | skip replaying the pcaps through Suricata and Snort |
| `-base-ref` | none | git ref used to reject unsafe changed symlinks (`vc-unsafe-symlink`), compare rule SIDs (`vc-sid-preserved`) and compare exploit source with captures (`vc-pcap-older-than-source`) |
| `-fix-rules` | false | rewrite the entries' rule files with every autofix applied first (local use; pass `-entry-id`, or every entry's rules are rewritten) |
| `-snort-etc`, `-snort-lib`, `-suricata-config` | CI image paths | engine paths for the replay |

## Rule files

The `*.suricata.rule` and `*.snort.rule` files of an entry, including sub-packages, are checked in five ways:
- **Linting:** by [idsrule](https://github.com/zeroSteiner/idsrule) and by the VulnCheck checks in `rulecheck.go`. Together they enforce the mechanically checkable parts of the vc-iai `style-rules` skill. `flowbits:noalert` (§3) and the buffer and technique choices (§14, §16) still need a reviewer.
- **gonids parse (`gonids-parse`):** every rule in a `*.suricata.rule` file must parse with [google/gonids](https://github.com/google/gonids), which the canary intel pipeline uses to edit rule metadata. gonids is stricter than Suricata, which silently ignores some things gonids rejects (a valueless `metadata` entry such as `variant`, say), and a rule gonids rejects is dropped from canary detections. Snort files are not parsed.
- **Parity (`vc-rule-parity`):** an entry's `.suricata.rule` and its `.snort.rule` twin, paired by name, must agree on each rule's msg, classtype and flowbits actions (§4), compared by position. The two differ only in engine syntax, so a divergence is a bug in one file. When the files hold different numbers of rules, the Snort file must hold fewer, and each Snort rule must have a Suricata rule with the same msg, classtype and flowbits actions (paired by msg, since placeholder SIDs are numbered per file). The pair is skipped when either file uses a Suricata-only feature such as base64 operations, which §4 allows to diverge.
- **Replay (`rule-pcap-match`):** every `*-unencrypted.pcap` or `*-unencrypted.pcapng` in a rule file's directory must make every rule file in that directory alert, and every rule must alert on at least one of those captures (style-rules §21). A rule whose msg contains `variant` (any case), such as `(Metasploit Variant)`, is exempt, as is a rule that cannot alert (`flowbits:noalert` or `noalert`). A directory with rules but no such capture only warns.
- **Frontmatter:** the README flags `suricataRule` and `snortRule` must match the files.

### Fixing a failing entry

Touching any file of an entry, even only its README, lints all of its rules. Most older entries predate these checks, so expect to update their rules too:

1. Run `go run . -dir ../../feed/ -offline -skip-rule-match -fix-rules -entry-id <id>`. This fixes:
   - indentation, spacing, trailing whitespace, the final newline and concatenated rules;
   - Snort 3 style `content:"x", depth 4` modifiers;
   - URI path depths.
2. Fix the rest by hand. The usual findings are:
   - `vc-msg-format`: the CVE right after `VULNCHECK`, and an ` Attempt` or ` Success` ending.
   - Capture groups, which become `(?:...)`.
   - Snort pcre buffer flags.
   - One option per line.
   - Flowbit names.
3. Keep each rule's SID when you edit or rename it. Keep the msg and SID of the Snort and Suricata twins in step.
4. If a rule is deployed with `SSLDecrypt` but the entry has no encrypted capture, either add `00-exploited-encrypted.pcap` or correct `targetEncryptedComms` and the rules' deployment metadata to match.

### idsrule checks

idsrule's generic checks cover:
- syntax, header and keyword validity;
- deprecated or wrong-dialect keywords;
- msg, sid and rev presence, plus duplicate msgs and SIDs (SIDs are checked across the whole feed);
- a `depth` or `within` shorter than its content, which can never match (`content-depth-too-short`);
- style: the four-space continuation indent, spacing, trailing whitespace, the final newline, and one rule per line.

Policy:
- **SIDs:** real SIDs must lie in 12,700,001 to 12,800,001. Placeholders below 12,700,000 (`sid:1`, `sid:2`, ...) are what new rules use; the reassign-sids workflow replaces them after merge.
- **msg prefix:** `VULNCHECK `.
- **Severity:** every finding is an error except `keyword-unknown`, `sticky-buffer-empty` and `value-unescaped-quote`, which are warnings.

### VulnCheck checks

| Check | Level | Rule (style-rules §) |
|---|---|---|
| `vc-msg-format` | error | msg ends in ` Attempt` or ` Success`; a CVE, if any, comes right after `VULNCHECK` (§2) |
| `vc-msg-first` | error | msg is the first option (§12) |
| `vc-reference-cve` | error | the msg's CVE has a `reference:cve,CVE-…`, and cve references are well formed |
| `vc-classtype` | error | classtype present and allowed (§11, plus `targeted-activity`) |
| `vc-classtype-admin` | warning | `attempted-admin`/`successful-admin` must be privilege escalation (§11) |
| `vc-flow-established` | error | every rule tracks an established flow (`flow:...,established`); a `udp` rule may give only a direction (`flow:to_server`), since its first datagram is never established |
| `vc-flowbits-name` | error | flowbits are named `vc-cve-YYYY-NNNNN`, optionally with a `-stage` suffix (§1) |
| `vc-flowbits-unset` | error | a tested flowbit is set in the same file (§1) |
| `vc-success-impact` | error | Success rules end their metadata with `impact successful-exploitation`, and only they carry it (§5) |
| `vc-success-direction` | error | `impact successful-exploitation` sits on a rule matching the server response (§5) |
| `vc-success-classtype` | error | a success rule upgrades an `attempted-*` classtype to `successful-*` (§11) |
| `vc-no-comments` | error | no comments in rule files (§8) |
| `vc-option-per-line` | error | options start on the line after the header, one per line; a content or pcre keeps its modifiers, a sticky buffer may share its line with its first match, and sid shares a line with rev (§12) |
| `vc-sid-rev-line` | error | sid and rev share a line (§12) |
| `vc-sid-placeholder-sequence` | warning | placeholders run `sid:1`, `sid:2`, ...; a repeated placeholder is an error (§6) |
| `vc-no-fast-pattern` | error | no `fast_pattern` (§10) |
| `vc-content-hex` | error | a content does not hex-encode a printable ASCII byte it could carry literally (§28) |
| `vc-pcre-buffer-flag` | error | Suricata pcre does not pick its buffer with a flag (§9) |
| `vc-snort-pcre-flag` | error | Snort `http_*` modifiers do not follow a pcre; use the pcre flag (§13) |
| `vc-pcre-anchor` | error | every pcre has a content in its buffer before it (§13) |
| `vc-pcre-capture-group` | error | no capture groups, unless a backreference needs them (§13) |
| `vc-pcre-trailing` | error | a pcre does not end in `.*`, `.+`, a quantified class such as `[^&]*`, or `$` (§13) |
| `vc-pcre-fixed-string` | error | a fixed string is a content, not a pcre (§13) |
| `vc-pcre-dotstar` | warning | prefer a bounded class to `.*` or `.+` (§15) |
| `vc-nocase-case-sensitive` | warning | no `nocase` on HTTP methods (§17) |
| `vc-uri-path-anchor` | warning | the URI path (the first `http.uri` content, when it starts with `/`) is anchored with `startswith` (Suricata) or `depth` (Snort) (§15) |
| `vc-uri-path-depth` | error | the path anchor's `depth` equals the decoded path length (autofixable) and it has no nonzero `offset` (§15). On the path anchor it replaces idsrule's `content-depth-too-short` |
| `vc-tcp-unbounded-content` | warning | raw tcp/udp/ip content is bounded by a buffer, offset/depth or distance/within, unless the rule has `isdataat`, `bsize` or `dsize` (§18) |
| `vc-snort-put-body` | warning | Snort `http_client_body` is not used for PUT bodies |
| `vc-sticky-buffer-scope` | error | a `file_data`/`pkt_data`/`base64_data` setter is followed by a content, pcre or byte_* that searches it |
| `vc-deployment-metadata` | error | deployment metadata matches `targetEncryptedComms`, which must be set (§7): `either` → Datacenter and SSLDecrypt, `no` → Datacenter, `yes` → SSLDecrypt |
| `vc-encrypted-pcap` | error | a rule deployed with SSLDecrypt has an encrypted capture (`NN-exploited-encrypted.pcap` or `NN-exploit-attempt-encrypted.pcap`, or `.pcapng`) beside it (§7) |
| `vc-sid-preserved` | error | with `-base-ref`: a rule that CI assigned a SID keeps it, and real SIDs are never invented (§6) |
| `vc-rule-parity` | error | the `.suricata.rule` and `.snort.rule` twins agree on each rule's msg, classtype and flowbits actions (§4); when their counts differ, Snort has fewer rules and each has a Suricata match |

## Shell evidence

`rule-pcap-match` passes whenever the Attempt rule matches the request, even when the exploit behind it failed, so the shell-evidence checks in `shell.go` look at what a successful reverse shell leaves behind. They run for an entry whose top-level `cve-*.go` catches a reverse shell: its `[]c2.Impl` list (the `supportedC2` slice, or the list passed straight to `config.New*`) holds `SimpleShellServer` or `SSLShellServer`, or the source polls `c2.HadSessions`. A webshell entry, whose list is empty, is skipped whatever else it mentions. `vc-pcap-older-than-source` is the exception: it runs for every entry with exploit source.

| Check | Level | Rule |
|---|---|---|
| `vc-pcap-older-than-source` | error | with `-base-ref`: when a top-level `cve-*.go` changed against the base ref, some `*-unencrypted.pcap` in the entry changed too (untracked files count); otherwise the evidence capture predates the exploit source. Every entry with exploit source, shell or not |
| `vc-unsafe-symlink` | error | with `-base-ref`: a changed symlink must use a relative, resolvable target that remains inside the repository |
| `vc-readme-listener-consistent` | error | in a README code block, a run command with `-lhost X -lport N` is followed (in that block, or the next ones up to the next heading) by `Starting listener on X:N` / `Starting TLS listener on X:N`, not some other address: a mismatch means the output was not captured from that command |
| `vc-dockerfile-symlink-copy` | error | when a top-level `*.go` (typically `reverse_shell.go`) is a symlink pointing outside the entry, the Dockerfile does not `COPY *.go` (docker cannot follow the link out of the build context, so the image build breaks); use `COPY cve-*.go ./` |

Findings carry no rule position: they read `ERROR: <ENTRY> - <path>[:line]: <message> [<check-id>]`.

## Tests

```sh
go vet ./... && go test ./...
```

`.github/workflows/pr-validate-tests.yml` runs them on PRs that change this tool. The rule-lint and shell-evidence fixtures under `testdata/feed` are described in [its README](testdata/feed/README.md).
