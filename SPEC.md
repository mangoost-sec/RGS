# RGS technical specification

**Current implementation:** Phases 0–1 on `main`, based on `efb08a2`. `request-generation-siem` 1.1.0, binary `rgs`. Local tests establish the client contract, not vendor acceptance. [PLAN.md](PLAN.md) defines acceptance tests; [PROGRESS.md](PROGRESS.md) tracks decisions and findings.

## Product contract

A SOC analyst runs `rgs.exe` on Windows x64, pastes indicators of compromise (IoCs), chooses a target and copies an editable **predicate** for a `WHERE` filter. RGS does not emit a complete statement or `WHERE` keyword, contact a SIEM, resolve hosts or execute queries. Processing is local. No installation, companion assets or configuration file should be required. Files explicitly chosen by the user (including network paths) and the system clipboard are outside process memory. Do not send telemetry or persist input, output or logs automatically.

## Engine contract

`Raw Input -> Line Splitting & Normalization -> Refang -> Independent Regex Matching -> Deduplication -> Escaping & Template Rendering -> Query Output + Unmatched Report + Execution Log`

This is the logical flow. In `crates/rgs-core/src/parser.rs` duplicate normalized lines short-circuit **before** matching; per-rule values are deduplicated **during** matching. Live analysis is separate from explicit generation.

1. `analyze` treats LF, CRLF and bare CR as record terminators. A trailing terminator adds no phantom row. Preserve original text and one-based positions. Remove one leading U+FEFF on the first line for matching only. Trim Unicode whitespace; count and skip blanks. Preserve punctuation: `example.org,` can miss Domain, and `https://example.org/a,` retains the comma. Report up to three warnings for trailing comma, semicolon, exclamation mark or right parenthesis. A final DNS root dot is allowed by Domain.
2. `refang` exempts drive-rooted, UNC and slash-prefixed paths. Otherwise replace `[.]`, `(.)`, `{.}`, `[dot]`, `(dot)` with `.`, `[:]` and `(:)` with `:`, `[at]` and `[@]` with `@`, case-insensitively, including inside URL paths. Normalize initial HTTP(S)/HXXP(S) with `://` or `[://]` to lowercase HTTP(S). `normalize_hash` lowercases exactly 32/40/64 ASCII hex characters, even for custom rules. Other standalone spelling and case survive. `refanged` counts changes before hash normalization and duplicate filtering.
3. `extract_url_host` supports HTTP(S), FTP(S), WS(S), independent of the URL rule. Check authority, whitespace, controls and backslashes in authority; parse with `url::Url` using an HTTP surrogate. Accept canonical IP text (IPv6 without brackets) or lowercased IDNA ASCII DNS labels, 1–63 bytes, total ≤253 excluding final dot. A malformed host can still match the full URL regex. Standalone Domain uses an explicit TLD list, Cyrillic letters and selected Cyrillic/punycode suffixes (`presets.toml:124–144`), not general IDNA validation. `пример.рф` and the host extracted from `https://пример.рф/` need not deduplicate. Do not silently merge distinct spellings.
4. `Config::compile_rules` creates immutable `CompiledRule` snapshots including disabled drafts. `CompiledRule::update` shares the cached `Arc<Regex>` or cached error when the pattern is unchanged. Built-in helper regexes use `LazyLock`. Rust `regex` 1.13.2 avoids catastrophic backtracking, but costs still scale with pattern and input size. `RegexBuilder` limits compiled size to 1 MiB and DFA cache to 256 KiB per regex. Empty and >8 KiB patterns are invalid. An invalid enabled rule blocks output for **both** targets even if unchecked or unmatched. Preview remains available but labeled incomplete. Disabled drafts are allowed.
5. For each distinct normalized line, each enabled, valid regex tries the full line, then the extracted host only on failure. `is_match` permits substring matches for unanchored patterns but emits the entire candidate. No name-based priority. URL and Domain/IP may both contribute; Raw gets no second synthetic host. `HashSet` is for membership only. Ordered vectors preserve first occurrence within each rule, configuration order between rules and field order within each mapping. Counts include unchecked rules. A checked match covers a line even if that host was already emitted.
6. `Analysis::unique()` = raw − blank − duplicates. `matched()` = unique − unrecognized, **including unchecked-only lines**. Covered lines = matched − unchecked; not the sum of rule counts. `omitted.len()` = duplicates + unchecked + unrecognized. Blanks have no row. Reasons in precedence order: `Duplicate removed`, `Category unchecked (…)` naming all matches, `Unrecognized`. `Omitted.normalized` is the changed full line, `host` a separate extracted host. Invalid or disabled rules are not omission reasons.

## Configuration and persistence

`crates/rgs-core/src/config.rs` embeds `presets.toml` via `include_str!`. The external file uses the same schema: a required `rules` array of ordered `[[rules]]` tables (`rules = []` is valid). Example copied from the built-in configuration:

```toml
[[rules]]
name = "URL"
enabled = true
pattern = '(?i)^(?:https?|ftps?|wss?)://\S+$'
mp_fields = "uri"
mp_template = '{field} contains "{val}"'
kuma_fields = "RequestUrl"
kuma_template = "{field} ILIKE '%{val}%'"
```

All seven keys are required: `enabled` is Boolean; the other six are strings. `pattern` accepts multiline TOML. `Rule::display_name` trims and substitutes `(Unnamed rule)` for empty names; names are not IDs. `StoredRule` accepts and drops legacy `multi_match`; other unknown keys fail at root and rule level. No version or automatic merge. The UI refuses to save enabled rules with incomplete validation or errors. `Selection.checked` is session-only and defaults to true in the editor.

The exact regexes and field strings live in `presets.toml`; ranges below are in emission order. **List** = `{field} in [{list}]` (MP) or `{field} IN ({list})` (KUMA). **Single** = `{field} contains "{val}"` (MP) or `{field} ILIKE '%{val}%'` (KUMA).

| Rules | Lines | MP | KUMA |
|---|---:|---|---|
| URL | 1–8 | Single | Single |
| IPv4, IPv6 | 10–50 | List | List |
| SHA256, SHA1, MD5 | 52–77 | List | List |
| Email | 79–86 | List | Single |
| Windows Path, Linux Path | 88–104 | Single | Single |
| Process | 106–113 | List | Single |
| Filename | 115–122 | List | List |
| Domain | 124–144 | Single | Single |
| Raw (only disabled default) | 146–153 | Single | Single |

- `startup_path([])` uses `current_exe()` with file name `rgs_config.toml`, not the working directory. `rgs.exe --config <path>` selects an absolute-resolved alternative. Invalid arguments or path-resolution failure report an error, use embedded rules and disable ordinary Save rather than writing to the working directory.
- A valid external config **replaces** defaults, masking later additions. Missing file: log and use defaults without writing. An explicitly requested missing file also shows a warning. Other startup read/parse errors: defaults, error and `save_blocked` (ordinary Save disabled). Failed interactive Load preserves the active configuration. Successful Load/Save updates path and saved baseline and unblocks Save. Save As is not a permanent startup preference.
- `src/config.rs::save` pretty-serializes, writes a same-directory `NamedTempFile`, calls `sync_all` then `persist`. No automatic directory creation, backup or fallback. Read-only locations can run with defaults or readable rules. Permission/replace failures surface in Configuration and log; changes remain in memory. Ordinary save failures offer **Save As...**. The successful path becomes active and the UI shows a `--config` relaunch command. Interactive reads, validation on load and writes run in background tasks. The editor and exit are guarded during file operations; startup file resolution and initial compilation remain synchronous. Do not assume network-share atomicity.
- **Reset Defaults** confirms dirty-rule discard, recompiles the current embedded set, resets checks and editor selection, invalidates analysis and logs. It neither deletes nor writes a file, changes the path/saved baseline nor clears a startup save block. Explicit save is required to persist the reset.

**Compatibility decision:** unversioned snapshots remain authoritative. No silent upgrades, fallback directory or speculative merges by name. Repair incompatible rules or explicitly reset and Save As. Future schema changes require an opt-in preview and backup plan.

## Rendering and trust boundary

`crates/rgs-core/src/generator.rs` parses each mapping into `Mapping` before use. `Analysis::render` uses the compiled rules retained in the analysis, not an independently supplied rule array. Only nonempty groups contribute. Empty output is logged as **No filter**. A failed operation never returns a partial predicate.

- One predicate per template: `{field}` then space, operator and operand. Operators are case-insensitive. Fields are 1–32 comma-separated, dot-qualified ASCII identifiers, each segment starting with a letter or underscore, followed by letters, digits or underscores. Empty fields fail. Limits: 4096 bytes per field string, 1024 per template.
- List operands: MP `in [{list}]`, KUMA `IN ({list})`. Quote each value, join with comma-space and emit once per field. Scalar operands: MP `contains`, `=` or `!=` with double quotes, KUMA `LIKE`, `ILIKE`, `=` or `!=` with single quotes. Exactly one `{val}` or `{raw_val}`; emit values outermost, fields innermost. Constant prefix/suffix text cannot contain braces, active quotes, controls or backslashes. Reject bare tokens, mixed placeholders, quoted lists, unbalanced quotes and arbitrary expressions. Do not rescan substituted text.
- MP groups and clauses use ` or ` inside/between parenthesized groups. Lists use double quotes. In a quoted scalar or list literal, prefix the active delimiter with `\`. Preserve ordinary PDQL path separators; double runs immediately before the delimiter character in the value or at value end. Do not assume this proves server-side backslash semantics.
- KUMA groups use `(\n  …\n)` with `\n  OR ` inside and `\nOR ` between groups (notation denotes LF). Lists use single quotes. Double literal backslashes and prefix the active delimiter with `\`. Only a scalar under `LIKE` or `ILIKE`, including one-sided patterns, receives `escape_like` **before** `escape_literal`: prefix `%`, `_` and `\` with `\` for pattern interpretation, then SQL-escape. Template wildcards remain intentional.
- Reject control characters remaining in trimmed indicators except tab, encoded as `\t`. CR/LF separate records. The opposite quote is not special. Keep literal `%` and `_` in equality predicates. For each target, confirm slash and wildcard behavior with approved synthetic vendor fixtures before a compatibility claim.

## Desktop workflows

`src/main.rs` runs `eframe::run_native` with `Renderer::Glow` (OpenGL), default fonts and `egui_extras::TableBuilder` for tables. `Cargo.lock` pins eframe/egui 0.34.3. `src/theme.rs` installs a dark palette, tries Windows Segoe UI/Symbol, Consolas and Cascadia Mono with fallback. Default 1250×780, minimum 760×520 logical units.

- **Generator** opens on MaxPatrol SIEM. Paste one line per IoC. Switch to KUMA, toggle enabled rule chips or All/None. Live metrics and collapsible, resizable **Not Included / Unmatched** follow input/selection, not the last filter. Table: Line, Original, Normalized, Host, Reason. **Copy List** joins original omitted lines with LF. Drag the pane divider. **Generate** replaces editable output on success; **Modified** compares to `last_generated`. **Copy** requests current nonempty text and shows **Copied** for two seconds, not OS acknowledgement. **Clear** resets both panes, generation error and analysis, not configuration/log. Failure logs an inline error and retains previous output. Source changes and generation failures mark prior output stale, independently of Modified; the Copy button requires confirmation. Output above 128 KiB opens in editable UTF-8 pages up to 32 KiB initially. Selection and undo belong to a page; the Copy button copies the complete edited predicate. Pages are not separate SIEM queries.
- **Configuration** displays path and unsaved-rule status. Load Config..., Save Config, Save As..., Reset Defaults and + Add Rule. `rfd` supplies file/discard dialogs. Select, reorder, enable or delete rows. New disabled `Rule::draft` has empty regex/fields and list templates. Edit name, resizable multiline Regex (72–600), fields and templates in **Selected Rule Editor**. **Test Pattern** directly tests a nonempty single-line sample as typed, no normalization, even for disabled rules; Match/No match or fix-regex hint. Selection change clears sample. Close hides editor, not a rollback. Invalid regex details on hover and in log. Load, reset and window close prompt before discarding dirty rules.
- **Execution Log**: in-memory, local `HH:MM:SS`, indented continuation lines, scroll to bottom, Copy Log/Clear Log. Logs configuration operations, regex errors and generation totals by enabled rule. Breakdown distinguishes matched and selected values, counts covered lines and emitted values, lists duplicate/unchecked/unrecognized omissions, and differentiates empty and failed generations. The log trims old lines after 256 KiB.
- **?** opens scrollable modal Russian **Справка — RequestGenerationSiem (RGS)**; **Закрыть** or **Esc** dismisses. Esc here is the explicit app binding. Editing shortcuts are delegated to egui, not custom global commands. Require Ctrl+A/C/X/V/Z, redo, keyboard selection and Cyrillic-layout parity in the replacement; no assumed Generate shortcut.

## Implemented boundaries and limits

- `crates/rgs-core` contains pure schema, presets, validation, regex matching, ordered analysis and bounded rendering. No GUI, filesystem, clock or clipboard dependency. `src/config.rs` owns CLI paths and persistence. `src/session.rs` owns editor state, provenance and output paging. `src/app.rs` and `src/theme.rs` remain egui presentation and orchestration.
- `src/worker.rs` accepts one running job and one replaceable pending job. Debounce edits for 150 ms, cancel obsolete revisions between rules, batches and values, and reject results for older sources or manual output edits. Explicit Generate bypasses debounce. A changed selection currently reruns analysis using cached regexes. Test Pattern uses the cached regex synchronously on samples ≤16 KiB.
- Local guards: 64 rules, 1 MiB TOML file, 4 MiB input, 50,000 lines, 16 KiB per line, 32 MiB logical match/report accounting (not a process RAM cap), 8 MiB rendered predicate. The bounded writer checks each append. Large output (>256 KiB) warns about vendor limits. No automatic query splitting: analyst batches are required until vendor byte/term limits and equivalence are established. Input editing still uses a full egui `TextEdit`.
- Windows x64 MSVC + Windows SDK: `cargo build --locked --release` → `target\release\rgs.exe`. `.cargo/config.toml` requests static CRT on Windows MSVC. `build.rs` uses `winresource` for `assets/icon.ico`; embedded `assets/icon.png` supplies the window icon. Non-debug builds suppress the console. `run_native` errors use `rfd::MessageDialog`; this does not catch panics. No custom manifest specified or `[profile.release]` in RGS. Verify actual PE manifest, DPI, dependencies, icon, startup failures and single-file offline launch. Benchmark LTO, stripping and codegen units before changing release defaults.
