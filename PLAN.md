# RGS engineering roadmap

The core extraction and desktop consolidation are complete. Only the CPUI application is built as `rgs.exe`. See [PROGRESS.md](PROGRESS.md) for historical results and [SPEC.md](SPEC.md) for the current contract.

## Phase 0 — Critical fixes (implemented)

| Task | Delivered | Evidence |
|---|---|---|
| 0A | `crates/rgs-core/src/generator.rs`: strict single-predicate grammar, both-target validation, operator-aware LIKE escaping and quoted-only legacy aliases. No unsafe compatibility mode. | `tests/pipeline.rs`, `tests/golden.rs` in core and original in-module goldens. |
| 0B | `parser.rs`, `src/main.rs`, `src/logger.rs`: BOM and CR handling, punctuation warnings, separate host, deterministic membership, invalid-rule gate, accurate totals and bounded log. | Parser fixtures, mixed ending tests, disabled/invalid rule tests, retention test. |
| 0C | `src/generator.rs`, `src/config.rs`, `src/main.rs`: stale-copy and exit guards, visible defaults, interactive file tasks, Save As recovery and relaunch hint. | Windows exclusive-lock, missing parent, corrupt TOML, Unicode Save As and worker revision tests. |
| 0D | `src/main.rs`, core and `.github/workflows/windows.yml`: fallible embedded parsing, optional icon, regex and input/output budgets, Windows CI checks. | Embedded rule and icon tests, cancellation and limit cases. Remaining constant-regex, capture and label invariants do not unwrap user I/O. |

**Local DoD passed.** Independent SIEM version acceptance, disconnected-share behavior, native modal interaction and end-to-end clipboard QA remain release checks. No external service was queried for vendor validation.

## Phase 1 — Core extraction and tests (implemented)

- **1A:** `Cargo.toml` and `Cargo.lock` define a workspace with `crates/rgs-core` and the existing desktop binary. The pure crate owns schema, compiled rules, selection data, analysis and rendering. Rendering uses the analysis snapshot. CLI paths and persistence stay in the host. `cargo tree --locked -p rgs-core` confirms isolation.
- **1B:** `crates/rgs-core/tests/fixtures` stores exact PDQL and KUMA predicates. `golden.rs` exercises all mappings, using a restricted Raw pattern for its distinct sample. `pipeline.rs` covers invalid contexts, control characters, aliases, limits and config round trips. UI tests drive the real worker, waiting deterministically without a production synchronous shortcut.
- **1C:** `src/engine.rs` and `src/generator.rs` provide debounce, bounded pending work, revision checks, cancellation and UTF-8 output paging. Bounded appends reject oversized filters. Reuse compiled rules rather than retaining a second cache of matches. Query chunking is deferred until SIEM owners provide verified limits; display pages do not alter query semantics.

- **1D (implemented):** Statically link PCRE2 for PCRE (Legacy)-style rules. Keep helpers separate. Verify all 13 presets, previous Domain configs, both output goldens, lookarounds, backreferences and bounded failure on anchored and unanchored patterns (`tests/pcre.rs`). Inspect the release PE import table for unexpected PCRE/CRT DLLs.

## Phases 2 and 3 — CPUI migration (implemented)

The standalone trial has been promoted into the root binary. `Cargo.toml` pins the same CPUI revision for the host and UI test harness. The charcoal theme and green checkboxes distinguish persistent enablement from session selection. Test slash escaping in both PCRE samples and configuration saves. Native interaction and release qualification are tracked below.

## Phase 4 — Hardening and release

**4A — Windows 10/11 x64 manual checklist** (selected backend):

- [ ] Offline standard user, writable USB-style folder, Program Files/read-only share, denied replacement, explicit Unicode config path, malformed and legacy configs; reset, restart and verify original files.
- [ ] Check 760×520 and 1250×780, DPI matrix, RDP, keyboard navigation, RU/EN input, IME, clipboard contention, copy list, manual edits, close prompts and Help.
- [ ] Run 1k/10k/50k mixed, all-unique, duplicate-heavy, unchecked, malformed and long-line inputs. Change target mid-run, cancel and repeat 20 cycles. Verify counts, bounded logs, deterministic hashes, memory recovery and chunk coverage or explicit refusal.
- [ ] Validate representative predicates and edge literals on approved SIEM versions with synthetic data; record version-specific limits and expected matches.

**4B — CI and packaging.** Maintain Windows MSVC workflow under `.github/workflows/`; run `cargo fmt --all -- --check`, `cargo clippy --locked --workspace --all-targets -- -D warnings`, `cargo test --locked --workspace`, `cargo build --locked --release`. Benchmark stripping, thin/fat LTO, codegen units and size vs speed; don't adopt `panic = "abort"` without a failure-reporting decision. Inspect `target\release\rgs.exe` with `dumpbin /headers`, `dumpbin /dependents` and Windows SDK `mt.exe` resource inspection. Verify x64 GUI subsystem, CRT, manifest/DPI, icons, no console and visible startup failures. Package only executable and required legal material, publish checksum, update `README.md` and embedded Help with config precedence, compatibility, shortcuts, limitations and build commands.

**DoD:** CI green, signed QA evidence and approved dialect policy, reproducible locked build, clean-machine smoke test and rollback artifact. No shipping dependency on the local cpui checkout.
