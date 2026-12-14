# RGS — local cpui experiment

Standalone Windows MSVC project, not a production dependency. The release executable can run without the framework checkout. Rebuilding needs the sibling `../addons/cpui` checkout relative to the RGS root (tested with the local 0.3.0 sources, HEAD `c226de1`, Rust 1.95). The path dependency uses the current files, not a Git pin. `rgs-core` supplies the actual engine; the existing desktop `config.rs` and `logger.rs` are shared by source path. No egui dependencies or changes to the parent workspace.

From the RGS root, in PowerShell:

```powershell
.\spikes\cpui\target\release\rgs-cpui.exe
# Optional: use a disposable config copy. Save Config overwrites this file.
.\spikes\cpui\target\release\rgs-cpui.exe --config "$env:TEMP\rgs-evaluation.toml"
```

Without arguments the experiment reads `rgs_config.toml` beside **its own** executable. Missing file means embedded presets. Avoid editing your actual saved config in the experiment. Keep any wanted configuration outside `target` before cleaning builds.

## Compare to egui

Launch `target\release\rgs.exe` separately. Use identical rules in both apps. The experiment defaults to an isolated directory; check the source label before comparison.

1. Paste these lines, Generate and open Not Included / Unmatched. Expect six raw, five unique, four matched, one duplicate and one unrecognized row.

   ```text
   hxxps://example[.]org/a_b
   192[.]0[.]2[.]1
   192.0.2.1
   пример.рф
   C:\Temp\файл.exe
   not an indicator
   ```

2. Switch to KUMA, check the stale warning, regenerate and compare the Copy result in an external editor. Toggle URL off and confirm Domain still includes the host. Drag the pane dividers. Try Cyrillic Ctrl+A/C/V/Z, IME composition, 150% scaling and remote desktop.
3. Configuration: select URL, test `https://пример.рф/`, edit its regex to `[`, confirm the validation block, undo, reorder and Save As. Load the copy and Reset Defaults. Check Execution Log and Russian Help.
4. For a large paste, `1..10000 | ForEach-Object { "host$_.example.org" } | Set-Clipboard` replaces your clipboard. Generate MP and edit page 2. Copy should include the entire filter; pages are not independent queries.

## Rebuild and verify

```powershell
cd spikes\cpui
cargo fmt -- --check
cargo clippy --locked --release --all-targets -- -D warnings
cargo test --locked --release
cargo build --locked --release
```

To regenerate screenshots for local review, set `$env:RGS_SCREENSHOTS = '1'` before running tests. PNGs are written to the ignored `target` directory. Tests use cpui's offscreen harness, not native clipboard/IME or a real SIEM. The evaluation is not the full migration gate. `git switch main` returns to the unchanged production checkout; the ignored build folder remains local.
