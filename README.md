<h1 align="center">
  <img src="assets/icon.png" width="48" alt=""><br>
  RequestGenerationSiem (RGS)
</h1>

RGS is a portable Windows x64 GUI that turns indicators of compromise (IoCs) into editable `WHERE` filters for **MaxPatrol SIEM (PDQL)** and **Kaspersky KUMA (ClickHouse SQL)**. It runs locally and needs no installation.

## Features

- Every enabled regex rule evaluates independently. The built-in `Domain` rule uses a list of common TLDs plus punycode and Cyrillic IDNs, so names like `svchost.exe` and `archive.zip` aren't treated as domains.
- RGS refangs and deduplicates input automatically. A full URL and its extracted domain or IP can contribute to the same filter.
- Use the built-in rules or save a portable `rgs_config.toml` beside `rgs.exe`. Click **?** for built-in help in Russian.

## Quick start

1. Download and run **`rgs.exe`** from [Releases](https://github.com/mangoost-sec/RGS/releases/latest).
2. In **Generator**, paste one indicator per line, choose a SIEM, select the categories you want, and click **Generate**. Edit or copy the output. **Not Included / Unmatched** explains why input lines were skipped.
3. In **Configuration**, edit rules, regexes, fields, and templates. Use **Test Pattern** to check an input directly against a regex, or **Reset Defaults** to switch to the current built-in rules.
4. Open **Execution Log** to see generation totals and configuration errors.

Templates use `{field}` for a field name (comma-separated fields are joined with `OR`), `{val}` for one value without automatic quotes (write `"{val}"` or `'%{val}%'` in the template), and `{list}` for a comma-separated list of quoted values.

## Build from source

On Windows x64 with Rust/MSVC and the Windows SDK installed:

```powershell
cargo build --locked --release
```

The executable is `target\release\rgs.exe`.

## Configuration and large batches

Run `rgs.exe --config "C:\path\rules.toml"` to choose another snapshot. A valid snapshot replaces the embedded rules. **Reset Defaults** changes the editor only; save explicitly. In a read-only folder use **Save As...**, then reopen with `--config`.

Enabled rules must have a valid regex and both target mappings. Use one predicate per template: MP `contains "{val}"` or `in [{list}]`, KUMA `ILIKE '%{val}%'` or `IN ({list})`, each preceded by `{field} `. Bare values and arbitrary expressions are rejected. See [SPEC.md](SPEC.md) for supported comparisons, aliases and limits.

Generation runs locally in the background. For large filters **Previous** and **Next** navigate editable pages; the **Copy** button copies the entire predicate. These pages are not independent queries. Split input manually if the 8 MiB local output cap or a smaller SIEM limit is reached.
