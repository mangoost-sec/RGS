<h1 align="center">
  <img src="assets/icon.png" width="48" alt=""><br>
  RequestGenerationSiem (RGS)
</h1>

<p align="center">
  A portable Windows GUI for turning indicators of compromise (IoCs) into SIEM filters.<br>
  Generate MaxPatrol SIEM PDQL and Kaspersky KUMA ClickHouse SQL <code>WHERE</code> conditions locally.
</p>

## Features

- Classify indicators with priority-ordered regex rules and independent **Multi** rules.
- Refang and deduplicate input automatically. Match a full URL and its extracted domain or IP at the same time.
- Edit the generated filter before copying it. **Not Included** shows skipped lines and why they were skipped.
- Start with built-in rules or keep your own portable `rgs_config.toml` beside the executable.

## Quick start

1. Download **`rgs.exe`** from [Releases](https://github.com/mangoost-sec/RGS/releases/latest) and run it on Windows x64. No installation is required.
2. In **Generator**, paste one indicator per line, choose a SIEM, check the categories you want, and click **Generate**. Edit or copy the output as needed.
3. In **Configuration**, edit rule priority, regexes, fields, and templates. Use **Execution Log** to see generation totals and configuration errors.

Templates use `{field}` for the current field, `{val}` for one value with explicit quotes in the template (for example, `{field} contains "{val}"` or `{field} ILIKE '%{val}%'`), and `{list}` for a comma-separated list of quoted values. If an older template relied on automatic quoting, add quotes around `{val}`.

## Build from source

On Windows x64 with Rust/MSVC and the Windows SDK installed:

```powershell
cargo build --locked --release
```

The executable is `target\release\rgs.exe`.
