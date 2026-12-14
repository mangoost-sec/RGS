# RGS engineering roadmap

Sequence: fix correctness in the shipping UI, extract and measure the engine, then decide whether to change renderers. Only Phase 3 requires a **Go**. A No-Go routes the existing egui application to Phase 4. Phases 0 and 1 are implemented; later phases remain proposals. Track task IDs in [PROGRESS.md](PROGRESS.md); behavior is defined in [SPEC.md](SPEC.md).

## Phase 0 — Critical fixes (implemented)

| Task | Delivered | Evidence |
|---|---|---|
| 0A | `crates/rgs-core/src/generator.rs`: strict single-predicate grammar, both-target validation, operator-aware LIKE escaping and quoted-only legacy aliases. No unsafe compatibility mode. | `tests/pipeline.rs`, `tests/golden.rs` in core and original in-module goldens. |
| 0B | `parser.rs`, `src/app.rs`, `src/logger.rs`: BOM and CR handling, punctuation warnings, separate host, deterministic membership, invalid-rule gate, accurate totals and bounded log. | Parser fixtures, mixed ending tests, disabled/invalid rule tests, retention test. |
| 0C | `src/session.rs`, `src/config.rs`, `src/app.rs`: stale-copy and exit guards, visible defaults, interactive file tasks, Save As recovery and relaunch hint. | Windows exclusive-lock, missing parent, corrupt TOML, Unicode Save As and worker revision tests. |
| 0D | `src/main.rs`, core and `.github/workflows/windows.yml`: fallible embedded parsing, optional icon, regex and input/output budgets, Windows CI checks. | Embedded rule and icon tests, cancellation and limit cases. Remaining constant-regex, capture and label invariants do not unwrap user I/O. |

**Local DoD passed.** Independent SIEM version acceptance, disconnected-share behavior, native modal interaction and end-to-end clipboard QA remain release checks. No external service was queried for vendor validation.

## Phase 1 — Core extraction and tests (implemented)

- **1A:** `Cargo.toml` and `Cargo.lock` define a workspace with `crates/rgs-core` and the existing desktop binary. The pure crate owns schema, compiled rules, selection data, analysis and rendering. Rendering uses the analysis snapshot. CLI paths and persistence stay in the host. `cargo tree --locked -p rgs-core` confirms isolation.
- **1B:** `crates/rgs-core/tests/fixtures` stores exact PDQL and KUMA predicates. `golden.rs` exercises all mappings, using a restricted Raw pattern for its distinct sample. `pipeline.rs` covers invalid contexts, control characters, aliases, limits and config round trips. UI tests drive the real worker, waiting deterministically without a production synchronous shortcut.
- **1C:** `src/worker.rs` and `src/session.rs` provide debounce, bounded pending work, revision checks, cancellation and UTF-8 output paging. Bounded appends reject oversized filters. Reuse compiled rules rather than retaining a second cache of matches. Query chunking is deferred until SIEM owners provide verified limits; display pages do not alter query semantics.

**Local DoD passed.** Reproduce with Windows MSVC: `cargo fmt --all -- --check`, `cargo clippy --locked --workspace --all-targets -- -D warnings`, `cargo test --locked -p rgs-core`, `cargo test --locked --workspace`, `cargo build --locked --release`. Run `cargo test --release --locked -p request-generation-siem release_workloads -- --ignored --nocapture` separately for the headless timing probe. See [PROGRESS.md](PROGRESS.md) for measurements and remaining external evidence.

## Phase 2 — Windows cpui spike, not a rewrite

**2A — Reproducible prototype (time-box: three engineering days).** Create a disposable standalone `spikes/cpui` package with its own workspace/lockfile, depending on `rgs-core` and `cpui` by path to `C:\Users\danil\Desktop\work_with_claude\addons\cpui\crates\cpui` (not the virtual workspace root). Record local content/diff and toolchain: local HEAD `c226de1`, working tree reported modifications; do not assume pristine release identity. Do not ship a developer-specific path. Verify `cargo +1.89.0 build --locked --release` after lock creation and repeat with supported stable MSVC. Compare resolved dependencies if the declared framework minimum cannot build the combined graph. RGS declares edition 2024 but no `rust-version`.

### Evidence from the local checkout

Relative to the cpui root; `src/` below abbreviates `crates/cpui/src/`. The public API differs from some widget names in the brief.

| Area | Observed implementation | Consequence for RGS |
|---|---|---|
| Host | `Cargo.toml:6–12`, `crates/cpui/Cargo.toml`, `crates/cpui/examples/hello.rs`: 0.3.0, Rust 1.89, `cpui::run`, `Options`, `App::ui`, winit. `crates/cpui-render/src/present.rs:34–36` selects `soft::Presenter` using softbuffer for Windows. | Immediate-mode flow transfers, egui types and paint code do not. CPU rendering removes the app's OpenGL context requirement, attractive on VMs/VDI/RDP; high DPI still costs CPU and buffer memory. `cpui-desktop` is not needed for basic windows. |
| Editing | `src/ui/text_input.rs:173–206,368–413,508`: `ui.textarea(&mut String)` is `text_input(...).multiline(3)`, not a separate `Textarea` type. `.mono()`, `.no_wrap()`, `.read_only()`, `text_selection`, `select_text`, `replace_text` exist. `src/ui/text_input/editor.rs:365–372,675–726` preserves multiline breaks, treats paste as a separate undo step and relayouts. | Test selection byte offsets, large paste, undo across tab changes and app-driven replacements. `src/edit.rs:144–207` stores changed strings and hashes text; `src/wrap.rs:573–627` caches text, reflows changed paragraphs and can rebuild on width change. One huge PDQL line differs from 10k short rows. |
| Windows text | `src/platform/windows.rs:116–176,200–219` uses `CF_UNICODETEXT`, bounded lossy UTF-16 reads to NUL, five open attempts with 5 ms waits, NUL-terminated writes. `Ui::copy_text` (`src/ui.rs:752`) has no success result. | Test contention, line endings and external paste fidelity. Do not infer success from dispatch. Consider a fallible Windows adapter if status is essential. |
| Keyboard and shaping | `src/platform.rs:633–662` maps non-Latin command keys by physical position. `src/input.rs:641–645`, `src/app/view.rs:987–995,1355–1366,1440–1472` route shortcuts, text, IME preedit/commit and caret area. `crates/cpui-render/src/text/shaper.rs` uses harfrust/skrifa; `text/font/candidates/windows.rs` in that renderer selects Segoe UI, Cascadia Mono/Consolas and fallbacks. | Russian keyboard typing is not IME composition. Test both separately, including candidate placement, selection and Cyrillic Help on a clean Windows image. |
| Data | `src/ui/table.rs:485,676–726,788,954`: `ui.table(columns, rows).show(...)`, selection, column widths and virtual body. `src/ui/list.rs:151,326,911`: public `ui.list(count).row_height(...).show(...)`; `virtual_list` is crate-private. `crates/cpui/examples/list.rs` declares 100k rows. | Use Table for diagnostics and rule cells; List for large log views. Verify row identity after reordering and copy of offscreen data from the model. List performance says nothing about text editing. |
| Shell | `src/ui/tabs.rs:56`, `resizable.rs:96–127,218,358`, `popup.rs:456,543,647`, `toast.rs:155` under `src/ui/`: `tabs`, `resizable(&mut size).first(...).second(...)`, `.vertical()`, `open_dialog`, `dialog`, `alert_dialog`, `toast`. `src/file_dialog.rs:304–352` provides keyed `show_file_dialog`/`file_dialog_outcome`; `src/platform/windows/file_dialog.rs` implements Windows dialogs. | Use in-app toasts, not OS notifications. Model pending modal/file actions explicitly. `src/app.rs:74,1099` supplies `close_requested` and `Options::icon`. Geometry in `crates/cpui-icons/src/lib.rs` avoids a separate icon font; retain RGS branding. |
| Cost and licensing | `docs/performance.md:4–12,37–42` reports 28 MB idle and 2.97 MB hello on Apple M4 Pro, **not Windows RGS**. `docs/roadmap.md` lists Windows 10 verified. `docs/versioning.md` permits breaking minor updates. `LICENSE`, `NOTICE`, `TRADEMARKS.md` referenced by NOTICE: Apache-2.0 with Winc attribution, no trademark grant. | Measure locally. Pin audited revision and lock dependencies. No RGS license file or package license declared: confirm distribution rights, include required license/NOTICE and change notices for modified upstream files, audit transitive terms. No final compatibility claim. |

**2B — Build the smallest representative slice.** Two editable panes, Generate using the same core, a resizable omitted table, a virtual log, a second tab with regex/sample inputs, Help dialog and copy feedback. Compare to Phase 1 egui with identical fixtures, release profile, CRT, hardware, resolution, DPI and target. Record CPU/RAM, OS build, local or RDP session, toolchain, binary bytes, working set and private bytes (idle after 30 s, peak and post-clear). Do not apply cpui's workspace profile to RGS implicitly.

**2C — Decision protocol.** Proposed budgets below are acceptance targets, not measurements. Run on Windows 10 and 11 x64 including a 4-vCPU/8-GiB VM without accelerated GL and an RDP session. Retain raw timings and checksums. Compare equivalent slices where egui runs. Warm up once, collect 20 trials per workload, report p95 and worst stalls.

| Gate | Pass criterion |
|---|---|
| Integrity | Paste 1k/10k mixed CRLF and LF indicators, 10k unique domains, 10k omissions, a long single-line PDQL result and multiline KUMA. Compare core output/diagnostics exactly. Repeat Ctrl+A/C/X/V/Z and redo, mouse/Shift selection across scroll, UTF-8 boundaries and copy to an external editor. Zero loss/duplication after documented newline normalization. Busy clipboard must not falsely confirm success. |
| Language and display | EN/RU layout switching, `Пример.рф`, Cyrillic paths, mixed scripts and supplementary characters; real Windows IME compose, cancel, commit once. No missing glyphs, broken caret, clipped controls or focus leakage. Test 100/125/150/200% DPI, monitor moves, reconnect and minimum window. |
| Interaction | For 10k mixed lines: p95 edit-to-paint ≤100 ms, paste-to-first-paint ≤500 ms, preview and explicit generation each ≤2 s p95. No event-loop stall >500 ms. At 10k table/list rows p95 scroll frame ≤33 ms. Worst expansion must stay responsive or surface the agreed size guard, never silently truncate. |
| Deployment and value | Single offline executable launches without extra runtime files or a GL context. Approved toolchain and licensing. Against matched egui slice, executable bytes, idle private bytes and peak private bytes each ≤110% of baseline. Require either verified deployment benefit on a constrained host or ≥15% lower idle private bytes or executable size. No growing retained memory across repeated clear cycles after warm-up. |

**DoD:** record builds, measurements, failures, workarounds and owner sign-off in ADR-02. **Go** only if all gates pass without maintaining a private editor fork. **No-Go** on any failed or unmeasured gate: retain egui, record upstream issues, re-test a pinned fix before reconsidering. No production dependency change during spike.

## Phase 3 — Conditional cpui migration

- **3A** `src/main.rs`, proposed `src/ui/{mod,theme,generator}.rs`, `Cargo.toml`, `Cargo.lock`: keep egui available for comparison. Add pinned backend, dark theme tokens, system font fallbacks, navigation, icon, split editors, filters, stale/modified status, clipboard and diagnostics. Compare golden results and manual-edit behavior.
- **3B** `src/ui/configuration.rs`, `src/session.rs`: migrate reorder/delete/enable, stable rule identity, editor resizing, Test Pattern, mapping errors, load/save/reset confirmations, asynchronous dialog completion and exit veto. Ignore outdated dialog returns.
- **3C** `src/ui/{log,help}.rs`, `build.rs`: virtual log with full-model copy, Russian scrollable modal with Esc/focus restoration, toasts and persistent failures. Keep ICO resource and embedded PNG. Port `src/app.rs` interaction tests before retiring legacy code/dependencies.

**DoD:** both backends match the approved workflow checklist and engine fixtures. Repeat Phase 2 on the full application. Remove old backend only after sign-off and a documented rollback revision.

## Phase 4 — Hardening and release

**4A — Windows 10/11 x64 manual checklist** (selected backend):

- [ ] Offline standard user, writable USB-style folder, Program Files/read-only share, denied replacement, explicit Unicode config path, malformed and legacy configs; reset, restart and verify original files.
- [ ] Check 760×520 and 1250×780, DPI matrix, RDP, keyboard navigation, RU/EN input, IME, clipboard contention, copy list, manual edits, close prompts and Help.
- [ ] Run 1k/10k/50k mixed, all-unique, duplicate-heavy, unchecked, malformed and long-line inputs. Change target mid-run, cancel and repeat 20 cycles. Verify counts, bounded logs, deterministic hashes, memory recovery and chunk coverage or explicit refusal.
- [ ] Validate representative predicates and edge literals on approved SIEM versions with synthetic data; record version-specific limits and expected matches.

**4B — CI and packaging.** Add Windows MSVC workflow under `.github/workflows/`; run `cargo fmt --all -- --check`, `cargo clippy --locked --workspace --all-targets -- -D warnings`, `cargo test --locked --workspace`, `cargo build --locked --release`. Benchmark stripping, thin/fat LTO, codegen units and size vs speed; don't adopt `panic = "abort"` without a failure-reporting decision. Inspect `target\release\rgs.exe` with `dumpbin /headers`, `dumpbin /dependents` and Windows SDK `mt.exe` resource inspection. Verify x64 GUI subsystem, CRT, manifest/DPI, icons, no console and visible startup failures. Package only executable and required legal material, publish checksum, update `README.md` and embedded Help with config precedence, compatibility, shortcuts, limitations and build commands.

**DoD:** CI green, signed QA evidence and approved dialect policy, reproducible locked build, clean-machine smoke test and rollback artifact. No shipping dependency on the local cpui checkout.
