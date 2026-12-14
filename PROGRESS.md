# RGS project status and decision log

**Status:** Phases 0 and 1 implemented on `main` against `efb08a2` (RGS 1.1.0). The shipping desktop still uses egui/Glow. No alternate backend work started. See [SPEC.md](SPEC.md) for the current contract and [PLAN.md](PLAN.md) for verification commands.

## Current baseline

- [x] GUI-free `rgs-core` workspace member, ordered analysis and validated rendering for both targets. All 13 embedded rules compile; 12 enabled by default.
- [x] egui Generator, Configuration, Test Pattern, Execution Log and Russian Help retained. Added stale-output protection, paged editing, visible configuration status, background file operations, close guard and bounded generation worker.
- [x] Windows MSVC release build and native startup smoke check. Added `.github/workflows/windows.yml`; local validation is not a hosted CI result.

### Verification record — 2026-12-14

Windows x64 MSVC, Rust/Cargo 1.95.0. Formatting, strict all-target Clippy, locked core tests, workspace tests and release build passed. **47 automated tests passed** (23 desktop, 15 core unit, 1 all-preset golden, 8 pipeline integration). One ignored timing probe was run separately in release mode. Core dependency tree inspected: no GUI or file dialog crates.

| Coverage | Evidence |
|---|---|
| Matching and schema | Original overlap, ordering, URL/host, path, hash, IPv4/IPv6, IDN and legacy cases plus BOM/CR, unsupported controls, invalid or oversized rules, cancellation and limit boundaries. |
| Query output | Two original inline dialect goldens plus `crates/rgs-core/tests/fixtures` for all rule mappings; prefix/suffix LIKE, equality, quotes, literal backslashes, placeholders and failed templates. |
| Host | Headless egui workflows, Unicode page edits, stale worker results, locked destination, malformed file, failed-save recovery, Unicode Save As and bounded log. |
| Windows | `target\release\rgs.exe` 8,819,712 bytes. Running with the existing adjacent config: responsive native window, window and executable icons present, clean close (exit 0). One sample ~2 s after launch: 93,138,944 working-set bytes, 98,131,968 private bytes. Not an idle or peak workload guarantee. |

### Release workload sample

`release_workloads` times job submission through completion and one headless egui frame at 760×520. Single local observations, **not** p95, native paint, clipboard or RDP measurements. No network queries. The first 10k-domain PDQL frame took 794 ms before paging; this motivated keeping full-copy semantics while limiting editor layout to a page.

| Input | Target | Output bytes | Worker ms | Headless frame ms |
|---|---|---:|---:|---:|
| 1k mixed | MP / KUMA | 97,454 / 87,533 | 3.2 / 2.7 | 34.7 / 20.4 |
| 10k mixed | MP / KUMA | 1,001,090 / 896,669 | 18.3 / 15.5 | 50.5 / 10.4 |
| 10k domains | MP / KUMA | 3,212,228 / 1,466,670 | 29.1 / 18.5 | 50.3 / 16.3 |
| 10k omissions | MP / KUMA | 0 / 0 | 9.7 / 9.0 | 40.0 / 16.7 |

## Review findings / tech debt register

Historical findings and line references below refer to `efb08a2`, **not** the reorganized tree. R01–R05 and R07–R09 have local fixes; R06 now has explicit snapshot precedence, visible fallback and manual recovery, not an automatic migration. R12 is mitigated by fallible startup and invariant tests. R10, R11 and R13 remain future gates. Startup config reads still precede first paint. Remote filesystem timeouts, manual dialog UX, actual clipboard delivery, full native stress and SIEM semantics remain unverified.

Severity reflects likely analyst impact, not proof of an incident. No confirmed Critical defect. Performance and migration entries are exposure estimates, not measured regressions. `cpui/` denotes the sibling checkout under `addons`.

| ID | Severity | Location | Issue | Recommendation |
|---|---|---|---|---|
| R01 | High | `src/generator.rs:38–49,79–118,145–176` | Bare scalars insert unchanged text. Quote tracking is not grammar validation; only exact `'%{val}%'` shape triggers KUMA wildcard escaping regardless of operator. Custom predicates can be malformed or overbroad. | 0A: validate context and field syntax, reject unsupported controls and ambiguous templates, test dialect semantics. |
| R02 | High | `src/parser.rs:91–96`; `src/app.rs:127–155,1285–1303` | Enabled invalid regexes are logged but silently excluded from analysis; a partial or empty query can still report success. | 0B: block Generate, identify invalid rules and label incomplete previews. |
| R03 | High | `src/app.rs:146–198,274–316,1073–1075` | Generate MP, switch to KUMA or fail regeneration: old text stays copyable. Modified only reflects editor differences, not source changes. | 0C: track generating revision/target and require stale-copy confirmation. |
| R04 | High | `src/app.rs:120–130,148–149,1105–1121`; `src/generator.rs:51–76`; `presets.toml:141–144` | Synchronous analysis, clause fan-out, joins, duplicate strings and whole-document editors can stall the UI or exceed SIEM limits. No split or size budget. | 0D/1C: preflight size, bound work, measure large single-line results, add verified chunk policy. |
| R05 | High | `src/app.rs:467–483,499–509,529–557,956–960` | Save failures preserve in-memory edits but closing has no dirty-rule guard. A denied save on a protected folder followed by exit can lose work. | 0C: offer writable Save As, veto dirty exit until explicit decision. |
| R06 | Medium | `src/app.rs:63–94,535–558`; `src/config.rs:13–44` | Explicit missing path falls back to defaults; valid old files mask new presets. Unsupported keys reject whole file. Reset does not persist automatically. | Surface source and fallback in Generator; preview versioned migration with backup. |
| R07 | Medium | `src/parser.rs:99–110,156–160,183–203` | BOM can prevent matching, punctuation survives, bare and URL IDNs differ, Normalized can display just a host. | 0B: separate host and normalized value, handle BOM, document spelling and punctuation rules. |
| R08 | Medium | `src/parser.rs:75–83,128–149`; `src/app.rs:131–145`; `src/logger.rs:5–28` | Matched includes unchecked; omitted includes duplicates not itemized inside its parentheses. Rule counts are not emitted counts. Log grows without bound. | 0B: distinguish coverage, omitted breakdown, emissions and empty output; cap retained entries. |
| R09 | Medium | `src/parser.rs:14–34`; `src/app.rs:834–850`; `src/config.rs:87–100` | Regex compilation on each edit and config I/O share the GUI thread. Default regex limits do not bound aggregate cost or slow share access. | 0D/1C: apply budgets, debounce and move blocking work to workers. |
| R10 | Medium | `cpui/crates/cpui/src/platform/windows.rs:126–176`, `wrap.rs:573–627`, `edit.rs:154–207` in that source tree | Clipboard write success is not surfaced; changed-text copies and paragraph reflow may dominate long PDQL edits. | 2B/2C: external round trips, contention, IME and stress gate before adoption. |
| R11 | Medium | `Cargo.toml:1–23`; `cpui/Cargo.toml:6–12`; `cpui/NOTICE` | No declared RGS license or MSRV. Combined toolchain compatibility, attribution and 0.x maintenance need approval. | 2A: verify locked builds, distribution terms and pinned revision. |
| R12 | Low | `src/main.rs:10–12`; `src/config.rs:83–85`; `src/parser.rs:218–240`; `src/generator.rs:80–88`; `src/app.rs:1207–1219` | Production expects/unwraps reviewed concern embedded data, constant regexes, guaranteed capture zero or constructed label format, not direct user I/O. Startup panics bypass the normal `run_native` error path. | 0D: protect startup invariants and test diagnostics; retain fallible handling for external data. |
| R13 | Low | `build.rs:1–9`; `.cargo/config.toml:1–2`; `Cargo.toml:1–23` | Icon and CRT configured, but no explicit custom manifest or release tuning. Actual PE contents and size not established. | 4B: inspect artifact and benchmark profiles before tuning. |

## Phase checklist

- [x] **0A** Validate SIEM contexts, escaping and compatibility.
- [x] **0B** Normalize boundaries, enforce valid rules and reconcile reports.
- [x] **0C** Protect output provenance, save recovery and unsaved exit.
- [x] **0D** Guard invariants and resource consumption.
- [x] **1A** Extract GUI-free `rgs-core` and host adapters.
- [x] **1B** Extend unit, integration and golden coverage.
- [x] **1C** Add revision-aware workers, size policy and egui baseline measurements.
- [ ] **2A** Pin and build the local Windows prototype; review licensing/MSRV.
- [ ] **2B** Implement representative editing, table, log and dialog slice.
- [ ] **2C** Record Windows gate results and Go/No-Go.
- [ ] **3A** If Go: port shell, theme and Generator.
- [ ] **3B** If Go: port Configuration, Test Pattern and dialogs.
- [ ] **3C** If Go: port log, Help and feedback; verify parity before retirement.
- [ ] **4A** Complete Windows stress, portability and dialect QA.
- [ ] **4B** Automate locked release, packaging, notices and documentation.

## Architecture decision records

- **ADR-01 — Core before UI (implemented).** `parser`, `generator` and `config` already avoid GUI imports. Extract rather than rewrite. Separate `checked`, path I/O, clock, logging and worker lifecycle; keep compiled rules and results revision-consistent. Cost: adapters and fixture migration. Benefit: a renderer decision cannot change matching semantics.
- **ADR-02 — cpui (pending; no production switch).** CPU rendering may improve GL-constrained deployment. Existing egui interaction tests and editing workflows are assets. Phase 2 must show parity and measurable benefit. Record revision, environment, trial data, failed gates, owner and date here. No-Go keeps egui; no second permanent UI by default.
- **ADR-03 — Portable snapshots (accepted).** Explicit `--config` outranks the adjacent snapshot; embedded rules are fallback, not an automatic merge. Preserve legacy imports and propose opt-in, backed-up upgrades. No hidden per-user override. A new schema needs a compatibility plan for older strict readers.
- **ADR-04 — Literal IoCs (implemented).** Templates are configuration, indicators are data. Require typed contexts, reject unsupported substitutions and preserve known-good output. Treat any legacy bare scalar change as a documented migration, not a transparent refactor.

## Open questions and required evidence

1. SIEM owners: which MP/KUMA versions, field types, literal and wildcard semantics, byte/term limits and chunk execution workflow must be supported?
2. Decision: reject unsupported contexts, preserve bare IDN spelling and retain the quoted legacy alias. No silent template conversion or unsafe override.
3. Config owner: stable preset identifiers, revision metadata and backup retention? How should deleted defaults be distinguished from older snapshots?
4. Desktop/release owners: acceptable MSRV, target VM specification, Phase 2 budgets, approved dependency/license notices and crash-reporting policy? Which clipboard failures need a fallible native adapter?
