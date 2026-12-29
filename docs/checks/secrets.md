# Secrets Detection Check

**Engine:** Go (white-box) — `go/internal/scanner/secrets/`, native since TASK-115
**Category:** `secrets`
**Emitted severity:** CRITICAL or HIGH
**Active probing:** No (static analysis)

## What It Detects

Hardcoded secrets, credentials, and API keys embedded directly in source code.

## Pattern Types

| Pattern | Example Match | Severity |
|---|---|---|
| **AWS Access Key ID** | `AKIAIOSFODNN7EXAMPLE` | CRITICAL |
| **AWS Secret Key** | `wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY` | CRITICAL |
| **Private Key (PEM)** | `-----BEGIN RSA PRIVATE KEY-----` | CRITICAL |
| **Generic API Key** | `api_key = "sk-live-abc123def456"` | HIGH |
| **Hardcoded Password** | `password = "mysecretpassword"` | HIGH |
| **JWT Secret** | `jwt_secret = "my-signing-key"` | HIGH |
| **Database Connection String** | `postgres://user:pass@host/db` | HIGH |

## How It Works

1. Walks `--code` recursively (or, in a `--diff` scan, reads exactly the changed files). Every read goes through one `os.Root` opened on the scan root, so no path the walk produces can resolve outside it, and a symbolic link is never followed
2. Reads every regular file that is text, whatever its name or extension (a `Dockerfile`, a `.properties` file and an extension-less `credentials` file included); see "What it reads and what it does not" below
3. Streams each file line by line in 64 KiB windows, so memory is bounded whatever the file or line length and **no line is skipped**: a line longer than a window is matched window by window. A window is `[1 KiB of context][owned region][4 KiB lookahead]`: a match belongs to the window in which it starts, the lookahead lets a match that crosses the boundary be seen whole, and the context shows the real bytes before the owned region, so a credential glued to a token before it (`key=AKIA...`, a letter, a quote) is not missed at a boundary (the windowed result is tested equal to the whole-line result at every offset across three window starts). A match longer than the lookahead is cut at the window end, and a left-context dependency longer than 1 KiB is not seen. A line is never skipped for its length, in any file type. **Redaction is carried across windows:** the spans one window redacts are carried into the next window's overlap (a span that ends at its window's end is open and is extended in the next window, to the end of the line for a rest-of-line credential such as a PEM body, or over the next run of bytes that are neither white space nor a quote for any other), so no byte of a credential that began in an earlier window reaches the `evidence` of a finding in a later one. Over-redacting is the safe error. A non-rest credential longer than the lookahead (4 KiB) does not match in any window, because the patterns need its end: that is a detection limit, not a redaction gap
4. Applies regex patterns to each window. A literal prefilter runs a pattern on a line only when the line contains one of the literals every match of that pattern needs; it is derived mechanically from the pattern and tested against the unfiltered patterns on a million generated lines, and a pattern with no certain literal always runs
5. **Redacts credential material at capture time** (see below), then frames the
   redacted line as evidence
6. Classifies the captured value as real-or-fixture and records the verdict on
   the evidence, which the confidence scorer turns into a named delta
7. Reports file path and line number for each finding

## What it reads and what it does not

Stated exactly, because `fendix verify` inherits this scope (a credential moved
into a file the scanner does not read is not found).

- **Read:** every regular file under `--code` that is text. The scanner has a
  list of known binary extensions (images, fonts, archives and packages,
  compiled code and objects, media, documents and databases, and key stores
  that are binary containers: `.png`, `.jpg`, `.woff2`, `.zip`, `.jar`, `.whl`,
  `.class`, `.pyc`, `.wasm`, `.mp4`, `.pdf`, `.sqlite`, `.p12`, `.pfx`, `.jks`,
  ...), and it skips those. Any other file is read, then proven binary or text by
  its first 8000 bytes: a NUL byte proves it binary, except in a file whose
  extension is one the scanner has always treated as source (`.py`, `.js`,
  `.ts`, `.jsx`, `.tsx`, `.go`, `.java`, `.rb`, `.php`, `.env`, `.cfg`, `.ini`,
  `.yaml`, `.yml`, `.toml`, `.json`, `.xml`, `.tf`, `.hcl`, `.sh`, `.bash`,
  `.zsh`, `.conf`, `.config`, and `.env`-style names), which is read anyway. A
  UTF-16 file is decoded, with a byte order mark or without one: a file whose
  NULs in the first 8000 bytes (at least 8, and at least one in eight units)
  fall almost only on one byte parity is read as UTF-16 of that endianness,
  while NULs spread over both parities stay binary. A UTF-16 file without a
  byte order mark used to be skipped as binary with nothing recorded. UTF-32
  text (with a byte order mark or without, both endiannesses) is decoded too; it
  used to be skipped as binary.
- **Not read, and a gap:** every other in-scope file the scanner could not read
  in full (below): over the cap, unreadable, or not text. Since round 5 (decisions
  D5-2 and D5-3, contract C6) nothing is left unread silently for a name, a marker
  or how the file looks.
- **Not read, and not listed:** a file of a known binary extension (listed above),
  and a file of an unknown kind whose first 8000 bytes hold a NUL and that is not
  UTF-16 or UTF-32 text (`errBinary`): extension-less compiled binaries would make
  listing every one noise. A scan that says `secrets` `ok` says nothing about
  them. Making the second kind lost evaluation would add a customer-owned gap to
  every repository with an extension-less binary; that is an open owner decision.
  `fendix verify`, by contrast, searches binary files (below) and treats an
  opaque one as unread.
- **Not read, and listed:** a symbolic link whose target is outside the scan
  root (`symbolic link`). Nothing else is declared out of scope. `<root>/.git`,
  only when it is a real git directory (a regular `HEAD` file, and `objects/` and
  `refs/` directories, probed with `Lstat` only), holds no source and is skipped
  quietly, without being listed. A `.git` or an `objects` directory anywhere else,
  or a `.git` with a forged or incomplete layout, is ordinary content and is read.
- **Not matched by any pattern, though read:** a credential that is encoded
  (base64, hex, escapes), split over variables or built at run time, and
  anything inside an archive. A scan that says `secrets` `ok` says nothing about
  those; `fendix verify` looks for several of these forms (below).

**No directory is skipped for its name or markers.** `node_modules`, `vendor`,
`dist`, `build`, `.venv`, `venv`, `.tox`, `__pycache__`, a directory with
`pyvenv.cfg`, a `node_modules/` with `.package-lock.json`, a `site-packages` with a
`*.dist-info`: all are read, and so are their files, minified, vendored and
generated code included. (Round 4 skipped them on marker files, and a banner or a
marker file can be written by anyone who can commit, so none is evidence about the
rest of a tree; round 5 removed every such exclusion, decision D5-2.) The scanner
used to skip those names, read only files with an extension on a list, skip every
JavaScript or TypeScript line over 500 characters, and read at most 1 MiB. **Cost:**
with no exclusion a repository that commits or installs `node_modules` takes much
longer: the round-5 verify owner measured the frontend checkout's `node_modules`
plus `.next` (3.4 GB together) at 0.9 s for the secrets scan before the change and
178.9 s after it (textscan 0.34 s before, 21.7 s after), with memory staying
bounded, time growing linearly with bytes and about 61% of the CPU in the
regular-expression machine; the budget owner's whole-scan run of the same tree
took 533 s with a peak of 2.7 GiB. Those figures were taken once, on a laptop or a
shared VM, were not re-measured for these docs and are not benchmarks. A scan whose
installed dependency tree is that large therefore takes minutes (the deadline of a
hosted scan is 24 minutes). Whether to raise the stage budget, parallelise the
walk, add a literal prefilter to textscan or add an explicit documented exclusion
is an open owner decision, and none was added: no installed-dependency tree is
excluded, because every provenance record that could justify it (`go.sum`, a
`package-lock.json`, a dist-info `RECORD`) is written by the repository being
scanned (owner amendment A1, see [`semgrep.md`](semgrep.md), "Scope").

## What `ok` means: scope (decisions D6, D5-2)

In `scanner_status`:

- A file the scanner reads that is over **134217728 bytes (128 MiB)**, cannot
  be opened or read, or was replaced between the walk and the read, a file that
  holds more than 20000 findings (it is not evaluated past that), and a
  directory it cannot list, is lost evaluation: `secrets` is `failed` /
  `execution_error` with the detail `lost evaluation: <N> in-scope files not
  read: <k> over 1048576 bytes (<path>, <path>, <path> +<m> more), <k>
  unreadable (<path>)` (each kind only when it applies, at most three paths
  each; an unreadable directory is named with a trailing `/`). **The label
  `over 1048576 bytes` is the one every Go analyzer shares; the secrets
  scanner's own cap is 128 MiB** (a streamed file costs time, not memory, and a
  file over it is far above any source file; GitHub refuses a push of one over
  100 MiB). The findings from the rest of the tree, and from the bytes read of
  the file, are kept, and the scan reads incomplete. **An over-cap file is lost
  evaluation whatever it looks like** (a lockfile, a source map, a minified or
  generated bundle included): its content is never evidence that it may be left
  unread. The hosted backend treats this `lost evaluation: N in-scope files not
  read` lead as repository-caused: it reads incomplete but earns no automatic
  refund.
- A link to something outside the scan root is declared out of scope and never
  a gap: `secrets` stays `ok`, and its detail lists it with the reason,
  `declared out of scope, not scanned: symbolic link 1 (linked/x.py)`. The
  complete list is in `metadata.coverage.limitations`, `secrets: declared out of
  scope, not scanned: symbolic link: linked/x.py`. A recognised lockfile (the
  closed list in [`semgrep.md`](semgrep.md), "Scope") is the only content-based
  exclusion the policy allows and would be listed the same way as `lockfile 1
  (<name>)`; **in this tree the scanner does not apply it**: a lockfile is read like
  any file (measured: a `Cargo.lock` and a `yarn.lock` holding a credential each
  produce a finding), so the reason is never written today.

`fendix verify` searches more widely than a scan reads, so that a credential
moved or reshaped is found; see below. It never reports `resolved`: a credential
found nowhere is `unknown` (Round 6, decision D4 Option A).

## `fendix verify` and secrets

`fendix verify <id> --baseline <report>` re-tests a finding from a saved
report. **Round 6, decision D4 (Option A): `verify` never answers `resolved`.**
Not finding a credential in an enumerated list of representations cannot prove it
is gone, because the list of ways to write a value down is open (encodings,
archives, media containers, a file name, history, a value built at run time).
The answer is `still-present` when the problem is seen again and `unknown`
otherwise, for every finding, every occurrence of a grouped finding and the fold
over a group (exit 1 and exit 2; verify never exits 0). Earlier releases (decision
D5-3, contract C8) resolved a secrets-scanner finding (rule id `secrets/<PATTERN>`,
no `source_tier`, white-box) when its whole verification scope was read and
decoded and the value was found nowhere, and a no-marker finding whose
provider-anchored rule fired nowhere; both are now `unknown`, and the sections
below describe the search that still decides `still-present`. To learn that a
finding is gone, re-run `fendix scan` and diff against the baseline. Every other
file-anchored finding (Semgrep, textscan, the Python engine, imported
SARIF, a baseline row with no `rule_id`) is `unknown`, exit 2, whatever the file
now holds. An active-probe finding is `unknown` whatever HTTP status the URL returns, and a
correlated finding is never `resolved` on one (a 401, 403, 404 or 410 is `unknown`): **an HTTP status alone never resolves anything** (a
401, 403, 404 or 410 on a correlated finding's endpoint used to read `resolved`
while the credential was still committed). **No re-test resolves.** A
URL-anchored passive finding (`Missing Content-Security-Policy`, a version string,
a CORS wildcard) whose observation now differs, and a dependency finding the
manifest scan no longer lists, are `unknown`, exit 2, and the reason says so
(`this is what one re-test observed, not proof that the vulnerability is fixed`):
one response is an observation, not a remediation. A `resolved` verdict from any
verifier is turned into `unknown` by a backstop in `verifyOne`, and the fold over a
group's occurrences cannot reach `resolved` either, so a future re-test cannot
resolve one by accident. A CORS
finding is re-tested with the scanner's own attacker `Origin`, so a server that
answers `Access-Control-Allow-Origin: *` only to a request that carries one is
`still-present` (before the change `verify` sent none and called it `resolved`).
The hosted backend reads a `resolved` from any producer other than the secrets
scanner as `unknown` as well (and from the secrets scanner only for an engine at or
above its `VERIFY_RESOLVED_MIN_ENGINE_VERSION`, which is unset by default and
moot while the engine never answers `resolved`).

1. It re-reads the finding's file with the scanner. If the same rule still
   fires anywhere in that file, the finding is `still-present`.
2. It searches the tree under `--code` for the credential **itself**, identified
   by the marker in the baseline evidence, `[REDACTED len=22
   sha256:0a8636d8...]` (the value's byte length and the first 4 bytes of its
   SHA-256). A rule stops matching when the literal changes shape; the value
   does not. The search is wider than a scan, and bounded (nothing it decodes is
   executed):
   - **Where.** Every file, text or binary (a binary file as raw bytes, and also
     with its NUL bytes removed, which finds UTF-16 text inside it; UTF-16 and
     UTF-32 text, with or without a byte order mark, is decoded), and the
     directories a scan would otherwise prune. Only `<root>/.git/objects`, and
     only when `<root>/.git` has a real layout, is history: it is not searched and
     is counted. **Any other git object store** (an `objects` directory beside a
     `HEAD` and `refs` somewhere else, a vendored or nested repository) is searched
     like any directory and recorded as unread content
     (`<dir>/ (a git object store that is not the scan root's own)`). Compressed
     streams (zlib, gzip, bzip2) are found by their header inside any file that is
     not text (a raw compressed file, an image's or a PDF's flate data, a git
     object), up to 16 MiB per stream and 4096 candidate headers per segment. The
     contents of gzip, bzip2, zip (jar, war, whl, apk, docx, ...) and tar files
     are searched too, recognised by their first bytes and not their name, to
     a depth of 4, within a bound of 1 GiB decompressed per top-level file and
     4 GiB in all.
   - **Which starting bytes.** A candidate starts at any byte that can start a
     value, not only after a non-alphanumeric byte, because the scanner reports
     a credential glued to the letters before it.
   - **Which forms.** The value as written, and: adjacent string literals,
     array elements (`["ab", "cd"]`), `.concat(` calls and line continuations
     joined; the escapes `\" \' \\ \/ \xHH \uXXXX \u{X} \UXXXXXXXX`, octal `\NNN`
     and `\N{NAME}` (ASCII names) undone; HTML and XML character references
     (decimal, hex, named; two passes) decoded; lists of character codes
     (`String.fromCharCode(65,75)`, `chr(65)+chr(75)`, `[65,75]`, `char[]{...}`,
     multi-line) joined; hex with or without separators (`:` `-` space `,` `;` `_`
     `.`) and with `0x` or `\x` prefixes decoded; `%XX` URL-encoding undone (twice);
     base64 (standard or URL alphabet, four alignments) and base32 (any case)
     decoded **up to two nested layers deep**, including hex inside base64 and the
     reverse and zlib or gzip inside base64, and the decoded bytes also read with
     their NUL bytes removed (base64 of UTF-16 text); and the value written
     backwards (one extra pass). **A value broken over lines is joined first**
     (round 5, DE5-01 and DE6-03): a line break that has encoded characters on both
     sides (one side at least 12 long; at least 4 columns wide when the lines are
     equal; CR, LF, indentation and one comment marker `# // * > ;` between them,
     at most 48 bytes), as in 76-column or MIME base64, a PEM block, a YAML block
     scalar, or base64 split over adjacent Python or JavaScript literals; and a
     break written as an escape or a reference (`\n`, `\r`, `&#10;`, `&#13;`,
     `%0A`, `%0D`). A base64 value whose `+` or `/` is written `%2B`, `\x2b` or
     `&#43;` is found too. Measured by the verify owner on a synthetic key: before
     the change wrapped, split, escaped-break, double-layer-wrapped and wrapped-hex
     copies all read `resolved` while the credential was committed (10 of 11);
     after it all read `still-present`, and the key removed or rotated elsewhere
     reads `unknown` (it read `resolved` until Round 6).
   - **A second guard.** Before it will answer anything but `still-present`, verify runs the secrets scanner
     over the whole tree. A sighting that carries the baseline's marker
     anywhere is `still-present`, so verify is at least as permissive as the
     scanner by construction.

   A hit anywhere is `still-present`, with the place and the form in the
   reason: `the same credential ([REDACTED len=22 sha256:0a8636d8...]) is
   still committed: found at Dockerfile:2 (as written). It is no longer reported
   by secrets/HARDCODED_PASSWORD in settings.py, but moving or reshaping a
   secret does not remove it from the repository.` (the place reads
   `enc.txt:1 (base64-decoded)` for a base64 copy and `x.zip!a.txt:1 (as
   written)` for one inside a zip).
3. When the file was re-read completely, the rule no longer fires in it, the
   whole scope was read and decoded, and the value is found nowhere, the finding
   is `unknown`, exit 2 (it was `resolved`, exit 0, before Round 6). The reason
   names what was and was not covered and always ends with the same warning. Its
   shape (the counts depend on the tree):
   `secrets scanner re-read all of settings.py and no longer reports
   secrets/HARDCODED_PASSWORD there, and the credential ([REDACTED len=22
   sha256:0a8636d8...]) was found nowhere: searched 3 text files (251.5 KB) and 1
   binary files as raw bytes under --code, including directories a scan prunes, for
   the value as written, with adjacent string literals and line continuations
   joined, backslash escapes (\xHH, \uXXXX, \N{NAME}), HTML character references and
   %XX undone, character-code lists, base64 and hex (with or without separators)
   decoded, up to two layers deep, compressed streams inside files decompressed,
   and the value written backwards; not covered: a value built at run time
   (case-changed, concatenated from variables, shifted or otherwise computed),
   encrypted, held in an image or another recognised media payload, or only in
   version-control history. Not detected is not the same as fixed: the ways a
   committed credential can be written down are open, and verify cannot see the
   repository's history, an encrypted copy or a value built at run time, so it
   answers unknown, never resolved. Rotate or revoke the credential, then re-run
   `fendix scan --code <path>` and diff against the baseline.` A `; not searched:
   <n> git object stores` follows the scope sentence when `<root>/.git/objects` was
   skipped. **A value built at run time is out of scope, and the reason says so:
   "not detected" is never worded as "fixed".** Rotate or revoke a committed
   credential whatever verify says. A no-marker baseline (a non-primary
   occurrence of a group, a signature-only rule, an older baseline) is `unknown` on
   the same terms: the value was never searched for, and a provider-anchored rule
   firing nowhere is absence, not proof (R6-E3 resolved it before Round 6).
4. Everything else is `unknown`, exit 2, and the reason lists what could not be
   read: a finding that is not of this scanner (above), a source file that no
   longer exists (`missing or inaccessible source is not proof of remediation`), a
   file or directory under `--code` that could not be read or was over the read
   cap, an archive it could not decode, a credential longer than 3 KiB, or a
   baseline whose evidence carries no marker (a non-primary occurrence of a group,
   a signature-only rule, an older baseline). Unread or undecoded content that
   makes the answer `unknown` includes: a **binary** file that is opaque (no
   recognised container and no decodable stream, at least 1 KiB, an entropy of at
   least 7.2 bits per byte over its first 8000 bytes, and not a recognised media
   container by its content: a PNG whose chunk types and CRCs parse, a JPEG whose
   segment chain is well formed (`APP0` must be `JFIF`, a long segment must name
   itself Exif, ICC or XMP), a GIF whose screen, extensions and images are
   well formed and lie inside the screen (a comment must be valid UTF-8 text; the
   trailer is the last byte when the length is known; Round 6, OR-14: a `GIF89a`
   header over noise read as a picture in 8 of 1,000 seeded runs),
   RIFF (WEBP/WAV) and WOFF/WOFF2 lengths that agree with the file size, a
   TrueType/OpenType table directory, ID3, Ogg, FLAC `STREAMINFO`, ISO-BMFF
   (MP4, MOV, HEIC) top-level boxes (an `ftyp` box of whole four-letter brands,
   then boxes of the types a base media file carries, with consistent sizes and
   zero-filled `free`/`skip`/`wide` padding; Round 6, R5-12: an `ftyp` box
   followed by any box with a printable type read as video in 1.9 % of seeded
   noise files and always for a hand-typed `free` box), an ICO directory; a file only *named* `.png`, or one that starts with a
   magic number and holds noise, is not one: round 5 made the check read the
   container, because a forged `GIF89a` header used to turn the opaque-binary rule
   off. A container can still carry arbitrary bytes in a comment or application
   segment, or in `mdat`: the check recognises framing, not pictures); a compressed stream cut before its end or past the bound, and a file
   with more than 4096 stream-header candidates; a `\N{...}` name outside the ASCII
   table; xz, zstd, 7z, rar, lz4, lzip, cab, an encrypted or undecodable zip or
   gzip; an archive nested deeper than 4; the search budget; and any git object
   store other than `<root>/.git/objects`. These are recorded under the existing
   `not text (NUL bytes)` kind of the lost-evaluation detail, with the reason
   written as a sentence (round 5 fixed a sanitiser that turned its spaces into
   `?`: `binary?content?that?is?compressed?or?encrypted`); a value that is itself
   one long encoded value after two layers is also unread
   (`an encoding nested more than two layers deep`). No new status, enum or report
   field. With no marker the credential cannot be searched for, and the answer is
   `unknown` whatever the rule.

**What the search does not cover.** A value built at run time or split over
variables (including one case-changed, shifted or otherwise computed from a
literal), encrypted, held in a recognised media payload (an image or a font: a
credential inside one is not found), or in a tiny (under 1 KiB) encrypted file,
and a value that exists only in version-control history (`<root>/.git/objects`).
The list of decoded forms is closed: uuencode, ascii85 or base85, rot13, hex of
base64 of hex, a
credential written as a file name and a tiny random file are not searched for, and
cannot be detected from content without calling ordinary text unreadable; that is
why `verify` no longer treats "not found in the forms listed in the reason" as
`resolved` (D4 Option A): the reason lists what was covered, the rest is the "not
covered" text, and the answer is `unknown`.

Exit codes: `still-present` 1, `unknown` and `not-found-in-baseline` 2; `verify`
never exits 0.

## Evidence redaction (v2.0)

Before v2.0 the scanner kept a 20-character raw prefix of every matched value
and framed it in a 120-character window over the source line. `evidence` is not
an internal field — the JSON, SARIF, HTML and PDF reporters print it, the GitHub
App posts it into PR comments, and the Jira integration pastes it into a ticket
body. Half of a 40-character token, distributed to all of those, is a leak.

Credential material is now replaced at capture time with a deterministic marker:

```
[REDACTED len=40 sha256:a3f19c02...]
```

- **Deterministic and unsalted**, so identical values render identically —
  evidence bytes stay reproducible and the dedup tiebreak stays stable, and you
  can correlate two occurrences of the same credential without carrying it.
- **A fingerprint, not a security boundary.** A low-entropy value is still
  recoverable from an 8-hex-char digest by dictionary.
- **Covers the union of every pattern's value spans on the line**, not just the
  emitting pattern's own match. Two credentials on one line used to ship each
  other in the clear inside the neighbour's window, and a one-line PEM (the
  shape of a Google service-account JSON) shipped the whole key body, because
  `PRIVATE_KEY` matches only the armour header.
- **Covers two credentials that stand beside a match with no name a pattern
  reads.** The secret half of an AWS key pair written as a tuple or as the
  arguments of a call (`("AKIA…", "wJalr…")`): a token of exactly 40 base64
  characters with an upper-case letter, a lower-case letter and a digit, on a
  line with an access key id. And the `private_key` of a service-account
  document on one line when it is not a PEM block. Both are redacted with the
  match and neither is reported: the rule, its findings and their identifiers
  are what they were.
- **Retained signal is deliberate and tested:** the PEM header, a connection
  string's scheme / user / host, the `"type": "service_account"` signature, and
  the assignment's variable name all survive.

> **Evidence text changed for every secrets finding.** A snapshot or golden file
> that pinned it needs regenerating. Fingerprints do not move: current builds
> emit the `fendix/v2` semantic fingerprint, which keys a secret on its rule,
> repository-relative file, and safe identifier. Evidence, credential material,
> line/column coordinates, severity, and decision fields are excluded, so
> capture-time redaction does not re-key `.fendix-ignore` rules or baseline
> entries.

## A credential in another analyzer's finding

The secrets scanner redacts what it matched in its own finding. A Semgrep rule
outside the `secrets` category and the Python analyzer report something else
about a line (an injection, a token decoded without verification) and publish
the line they found, which can hold a credential the scanner redacted one
finding further down, or one it has no rule for.

Before a report is written, every finding has the credentials in its source
text replaced by the same marker, in `evidence`, in `sink` and in each
`taint_chain[].expr`. The scanner's own finding gets the replacement too, on
top of what it redacted when it read the line:

- **Whatever a pattern of the secrets scanner captures in that text**, reported
  or not: a database URL's password, a key in a known format, a password
  assignment.
- **Three forms that carry a credential in a line of code** and that the scanner
  reports no finding for: basic authentication in a curl command
  (`curl -u name:PASSWORD`), a password in the userinfo of a URL of any scheme,
  and a credential in the query of a URL (a property named for one:
  `password=`, `sslpassword=`, `token=`, `secret=`, `api_key=`).
- **The literal key of a call that signs or verifies a token**: the second
  argument, or `key=` / `secret=`, of `decode`, `encode`, `verify` or `sign`
  called on a token library (`jwt.decode`, `jose.jwt.encode`,
  `jsonwebtoken.verify`), when that argument opens with a string literal. For a
  finding of one of the engine's own JWT rules the call is also read by its
  bare name (`from jwt import decode`).

```json
{
  "rule_id": "python.ast/PY_JWT_WEAK",
  "evidence": "return jwt.decode(token, \"[REDACTED len=16 sha256:9f5a8739...]\", options={\"verify_signature\": False})",
  "sink": "return jwt.decode(token, \"[REDACTED len=16 sha256:9f5a8739...]\", options={\"verify_signature\": False})"
}
```

- **Only the credential changes.** A line with none is published byte for byte
  as the analyzer wrote it: an option name, an algorithm name, a route path and
  a query stay, and so does a key that is a name or a lookup
  (`os.environ["JWT_SECRET"]`).
- **Identity does not move.** The fingerprint and the occurrences are stamped
  from the text as written, before the replacement, so a baseline, a
  fingerprint ignore rule and a tracked issue made by an earlier release keep
  matching. The fingerprint of a code finding reads its `sink`, so for a finding
  whose sink held a credential it cannot be recomputed from the published
  report: use the `fingerprint` the report carries. A consumer that compares the
  `sink` text of two reports sees that one finding's sink differ between a
  report of an earlier release and a report of this one.
- **The same text in every output.** The JSON, SARIF, HTML and PDF reports and a
  baseline written with `--save-baseline` carry it.
- **`fendix report` replaces them too.** It renders a stored report, which can
  be one an earlier release wrote with each line as its analyzer found it. The
  credential is replaced in what is rendered; the stored file is not rewritten,
  and the fingerprints in it are passed through. See
  [A stored report rendered again](#a-stored-report-rendered-again).
- **An imported result** (`fendix import`) is another tool's text. The patterns
  and the three forms apply to it; a call by its bare name is not read as a
  token call.

What this does not cover:

- A credential that the 200-character cut of a Semgrep line divides is replaced
  only if what is left of it still has its shape.
- A token key that a call wraps (`bytes("…")`, an environment default) and a
  credential in a form no pattern reads are published as written.
- A report an earlier release made is not rewritten. It can hold these values in
  the clear, and so can anything copied from it; rendering it again with
  `fendix report` replaces them in the new rendering only.
- A token call is read 4 KiB into its arguments.

### A stored report rendered again

`fendix report` renders a stored report as JSON, HTML, SARIF or PDF. The report
can be one that v3.8.3 or an earlier release wrote. What is rendered from it
carries the text a scan of this release publishes:

- **Another analyzer's finding**: the credentials on its line replaced, as
  above.
- **A finding of a Semgrep `secrets` rule** whose match is the statement a
  credential is in: the statement with its literals replaced. See
  [Evidence of a `secrets` rule](semgrep.md#evidence-of-a-secrets-rule).
- **The secrets scanner's own finding**: a credential that stood beside the
  match is replaced with it. That is the secret half of an AWS key pair in the
  evidence of an access key id, a `private_key` that is not a PEM block in the
  evidence of a service-account document, another credential property of a
  JDBC connection string, and the three forms above.

What an earlier release stored was cut to its window, or at 200 characters,
before anything was replaced. A value the cut divided is replaced up to the
cut, and its marker describes what was left of it, not the whole value. A
stored Semgrep finding is known by its `source_tier`; one with none is read as
another analyzer's.

Rendering is stable. A report this release wrote, rendered as JSON, comes out
byte for byte as it went in, and so does one that was already rendered. The
stored file is never rewritten, and the fingerprints and occurrences in it are
passed through unchanged.

## Fixture-shaped values (v2.0)

`FAKE_API_KEY = "08bf2e526…"`, `ghp_` followed by 36 `A`s and AWS's own
documented `AKIAIOSFODNN7EXAMPLE` used to score at exactly the confidence of a
live production credential, because nothing downstream of the regex looked at
the value or the name it was bound to.

Each captured value is now classified against four deterministic rules:

1. A `FAKE_` / `TEST_` / `DUMMY_` / `MOCK_` / `EXAMPLE_` / `PLACEHOLDER_` /
   `SAMPLE_` assignment key (snake, kebab or camelCase)
2. A placeholder word inside the value
3. A long identical run, or a single dominant byte
4. A value too short to be a credential

A classified value earns a named **−20** delta *and* forfeits the **+30**
`deterministic detection` bonus, so a fixture-shaped secret lands in the LOW
band where a real one lands HIGH.

This is de-escalation, never suppression: the finding is still emitted, at the
same id, severity, endpoint and evidence. It is deliberately **not** folded into
the existing placeholder suppression, which *drops* matches — "EXAMPLE" appears
inside real leaked keys too.

The classifier is pure and rule-based: no model, no randomness, and every point
it costs is a reason line in `confidence_reasons` that reconciles with
`confidence_score`. Boundary cases are pinned — `latest_token`, `testament`,
`testing_key` and `TESTING_KEY` do **not** classify as fixtures, and neither do
Stripe's documentation key, a 48-character OpenAI key, or a database password.

> **`confidence_score` and `confidence_band` moved for affected findings**, and
> both are serialized into JSON and SARIF. Severity, `status`'s severity input
> and the `confidence` enum are untouched. Because a `LOW` band never blocks,
> this can change an exit code — see
> [`--enforce-confidence`](../../README.md#common-scan-flags).

## References and documentation (Release Closure Sprint)

**A reference to a secret is not a credential, and only the value decides (NEW-E1).**
A value that is a well-formed reference to a secret held elsewhere is not reported: an
AWS ARN of Secrets Manager, SSM Parameter Store or KMS (partitions `aws`, `aws-cn`,
`aws-us-gov`, with a region, a 12-digit account and the service's own resource form), an
RDS-managed secret name (`rds!db-<uuid>`, `rds!cluster-<uuid>`) or a GCP Secret Manager
resource name (`projects/<id>/secrets/<name>`, optionally with a location and a version).
The check reads the credential's own value and nothing else on the line, and the whole
value has to be the reference: a resource name elsewhere on the line, a value that only
contains one or starts like one and carries other text, and one with another string glued
to its front are reported as the credential they are. Before this change the check read the
whole line, so a real credential on a line that also named such a resource (a link to a
project board, say) was not reported.

**A credential in documentation is a sample unless it can be shown real (RC-10b).** In a
documentation file (`models.IsDocPath`: prose markup, README-style files, text and HTML
under a docs directory that are not served; never a deployable file under `docs/` and
never a file named for what it holds, such as `credentials.txt`) a pattern match earns
no deterministic-detection weight unless the bytes of the file prove it real without the
provider: a GitHub token whose checksum is valid, a private key whose body parses, or an
AWS access key id with its secret beside it. Those keep their weight and can block. Any
other real-format credential in documentation is WARN, and one whose value is also
demonstrably synthetic (a placeholder, a published example, a sequence, a template, or a
common sample password such as `password123`) is INFO. The finding, its evidence and its
severity are kept; only the status moves
([`DECISION_POLICY.md`](../DECISION_POLICY.md), "Test code and documentation"). The
synthetic-value classifier and the common-placeholder list now apply in every file, and the
findings of a file are grouped by that judgement, so a sample never shares a finding, or a
status, with a stronger credential.

## Example Finding

```json
{
  "title": "AWS Access Key ID hardcoded",
  "severity": "CRITICAL",
  "source": "whitebox",
  "category": "secrets",
  "endpoint": "src/config.py:14",
  "evidence": "AWS_ACCESS_KEY_ID = \"[REDACTED len=20 sha256:7c1e9b40...]\"",
  "fix": "Remove hardcoded key. Use environment variables or a secrets manager. Rotate the exposed key immediately.",
  "references": ["CWE-798"],
  "confidence": "HIGH",
  "line": "src/config.py:14"
}
```

The variable name survives redaction on purpose — it is what tells a reviewer
which credential to rotate. The same finding with the value bound to
`FAKE_AWS_ACCESS_KEY_ID` keeps its CRITICAL severity but lands in the LOW
confidence band, and so does not block a build.

## References

- [CWE-798: Hardcoded Credentials](https://cwe.mitre.org/data/definitions/798.html)
- [CWE-321: Hard-coded Cryptographic Key](https://cwe.mitre.org/data/definitions/321.html)
