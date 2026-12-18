<h1 align="center">
  <img src="assets/icon.png" width="48" alt=""><br>
  RequestGenerationSiem (RGS)
</h1>
<p align="center"><a href="README.md">Русский</a> · <strong>English</strong></p>

RGS is a portable Windows x64 GUI that turns indicators of compromise (IoCs) into editable `WHERE` filters for **MaxPatrol SIEM (PDQL)** and **Kaspersky KUMA (ClickHouse SQL)**. It runs locally and needs no installation.

## Features

- Every enabled regex rule evaluates independently. The built-in `Domain` rule uses a list of common TLDs plus punycode and Cyrillic IDNs, so names like `svchost.exe` and `archive.zip` aren't treated as domains.
- RGS refangs and deduplicates input automatically. A full URL and its extracted domain or IP can contribute to the same filter.
- Use the built-in rules or save a portable `rgs_config.toml` beside `rgs.exe`. Click **Help** for built-in help in Russian.

## Quick start

1. Download and run **`rgs.exe`** from [Releases](https://github.com/mangoost-sec/RGS/releases/latest).
2. In **Generator**, paste one indicator per line, choose a SIEM, select the categories you want, and click **Generate**. Edit or copy the output. **Not Included / Unmatched** explains why input lines were skipped.
3. In **Configuration**, edit rules, regexes, fields, and templates. Use **Test Pattern** to check an input directly against a regex, or **Reset Defaults** to switch to the current built-in rules.
4. Open **Execution Log** to see generation totals and configuration errors.

Generator rule mappings use `{field}` for a field name (comma-separated fields are joined with `OR`), `{val}` for one value without automatic quotes (write `"{val}"` or `'%{val}%'` in the template), and `{list}` for a comma-separated list of quoted values.

**Configuration → Enabled** determines which rules run and is saved with the configuration. The **Generator** checkboxes only control which matches go into the current filter. A green border indicates matches, not selection.

## Templates

Select **Templates → New Template** or choose an example and switch to **Edit**. Name the query and paste your own text, for example:

```text
{{field}} = {{value:kuma}} AND day = '{{today}}'
```

**Detect Fields** creates one input per distinct variable in order of appearance. Alternatively, set **Fields** to 0–32, name the inputs and use **Insert** to append variables. Use **Fill** to enter values and **Copy Query** to copy the preview. With `SourceHost` and `workstation.example` the example becomes `SourceHost = 'workstation.example' AND day = 'YYYY-MM-DD'` with the actual local date.

- `{{name}}` substitutes raw text, suitable for a trusted field name or expression. `{{name:mp}}` and `{{name:kuma}}` quote and escape a string literal, including the surrounding quotes. Repeated names use one input. Values are not reinterpreted as template syntax.
- `{{today}}`, `{{yesterday}}` and `{{now}}` are automatic local dates (`YYYY-MM-DD`) or a timestamp (`YYYY-MM-DD HH:MM:SS`).
- **Save Config** saves both rules and template definitions, never entered values. Switching templates clears the current values. Configs without a templates section open with four examples, including **ip2host - MP** and **ip2host - Kuma**. **Reset Defaults** resets both rules and templates.

Drag the handle below **Query template** to resize it in either Fill or Edit mode. **Delete** asks for confirmation and is disabled when the library is empty.

### Indicator scope

The rules recognize common indicator forms, not every syntactically possible file, mailbox or domain. Process means a bare `.exe` or `.scr` name. Filename uses an extension list, including documents and archives; Domain uses selected suffixes and punycode. Windows Path handles absolute drive and UNC paths, and Linux Path starts with a single `/`. Raw intentionally matches everything when enabled. Disable Raw to see unrecognized lines.

### PCRE (Legacy) patterns

Enter the pattern body without `/…/g`. Use inline flags such as `(?i)`. RGS enforces slash-delimiter escaping before compiling with PCRE2: write `\/` for a literal `/`, even inside a character class. For example, `[\\\/]` matches either kind of path separator; `[\\/]` is rejected. In older snapshots, correct bare slashes in the editor or use **Reset Defaults** if you don't need custom rules. Check the result with **Test Pattern** before saving.

## Build from source

On Windows x64 with Rust 1.95.0/MSVC, Git and the Windows SDK installed (Cargo fetches the pinned CPUI revision):

```powershell
cargo build --locked --release
```

The executable is `target\release\rgs.exe`.

## Configuration and large batches

Run `rgs.exe --config "C:\path\rules.toml"` to choose another snapshot. A valid snapshot replaces the embedded rules. **Reset Defaults** changes the editor only; save explicitly. In a read-only folder use **Save As...**, then reopen with `--config`.

Enabled rules must have a valid regex and both target mappings. Use one predicate per template: MP `contains "{val}"` or `in [{list}]`, KUMA `ILIKE '%{val}%'` or `IN ({list})`, each preceded by `{field} `. Bare values and arbitrary expressions are rejected. See [SPEC.md](SPEC.md) for supported comparisons, aliases and limits.

Generation runs locally in the background. For large filters **Previous** and **Next** navigate editable pages; the **Copy** button copies the entire predicate. These pages are not independent queries. Split input manually if the 8 MiB local output cap or a smaller SIEM limit is reached.
