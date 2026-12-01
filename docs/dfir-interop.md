# DFIR-tool interop — KAPE, Velociraptor, Timesketch, Plaso

AgentDFIR fits into the collection and timeline stack IR teams already run, in both directions.

## In: triage trees and images → one sealed package

```sh
agentdfir collect --import /cases/host42/kape-output --case-id CASE-42 --operator "Your Name"
agentdfir collect --import /mnt/image/root                   # mounted disk image
```

`--import` walks a KAPE, Velociraptor, CyLR or image tree, finds **every user profile** that holds a known AI agent product (by config presence — nothing is executed, symlinks never followed) and collects **all products for all users** into one `.adfir` package. Every artifact carries the profile's user; `case.json` records `mode=import-tree` and the import root. Collector manifests are applied for every platform, so a Windows tree analyzed on a Mac or Linux workstation is collected correctly.

Discovery works on layouts such as `C/Users/<u>/…` (KAPE), `uploads/<client>/C%3A/Users/<u>/…` (Velociraptor), `home/<u>/…` and `root/…` (Linux images).

### Agent directories moved by an environment variable

An agent can keep its files outside its default folder when a variable says so (`CLAUDE_CONFIG_DIR=/srv/claude`, `CODEX_HOME=/data/codex`). Discovery by config presence does not see such a directory, so every collection (`collect` live and `--path`, `run`, `--import`, `--image`) also text-searches the files that set the environment for the variables listed in each product's `config_env`. Nothing is executed or evaluated.

| Searched | Files |
|---|---|
| Each home | `.bashrc` `.bash_profile` `.bash_login` `.profile` `.zshrc` `.zprofile` `.zshenv` `.zlogin` `.pam_environment` `.config/fish/config.fish` `.config/environment.d/*.conf` |
| Each system root (`etc/` and `private/etc/`) | `environment` `environment.d/*.conf` `profile` `profile.d/*` `bash.bashrc` `zsh/*` `zshenv` `zprofile` `zshrc` `zlogin` |

Homes are the collected profile (live, `--path`) or, in a tree or image, every directory that holds one of the home files, found with the same walk as profile discovery, so a home whose agent folder is gone is still searched. A home at `<root>/home/<u>` or `<root>/Users/<u>` belongs to `<root>`; a direct subdirectory of the import root that holds `etc/` (a staged image volume, a drive folder) is a system root of its own. Offline trees are read from the tree, never from the analysis host.

What happens to a match:

- **Shell files and `.pam_environment`:** reported only. Each match is a `relocation_hint` entry in `collection.jsonl` (file, line, variable, product, the line text, `status: not_collected`, reason) and a warning in the summary: `agent directory may be relocated: CLAUDE_CONFIG_DIR set in /home/alice/.bashrc:1 (claude-code); not collected: shell value not evaluated`.
- **`/etc/environment` and `environment.d/*.conf`:** a plain `NAME=/absolute/path` line (optional surrounding quotes) is read without a shell. The path, resolved inside the tree for `--import` and `--image` and on the host when live, is collected as an extra config root of that product (its `${CONFIG_ROOT}` entries), logged as `relocation_hint` with `status: collected`, and printed as `Relocated: /srv/claude collected for claude-code (found through relocation hint /etc/environment:1)`. A value holding `$`, a backquote, a backslash or `..`, or a relative path, is reported only. `collect` (live or `--path`) collects it only for the product being collected, `run` for every product it collects.

Bounds: at most 1 MiB is read from each file and 256 files per search; every path component is checked against its parent's listing and a symbolic link is never followed. A link, a truncated file or the file limit is logged as `relocation_search_limited` and printed as a warning, so a sealed collection does not silently lack a moved directory. launchd property lists and the Windows `Environment` registry values are not read (not implemented).

`config_env` in `products.json` and in product packs takes one name or a list in precedence order. Variables come from the product's own documentation or source: `CLAUDE_CONFIG_DIR` (Claude Code, [`docs/claude-code-forensic-artifacts.md`](claude-code-forensic-artifacts.md)), `CODEX_HOME` (Codex CLI, `find_codex_home` in openai/codex `codex-rs/utils/home-dir/src/lib.rs`). Codex's `CODEX_SQLITE_HOME` (`codex-rs/state/src/lib.rs`) moves only the SQLite state database, not the config directory, so it is not listed. The author of issue #79 offered a table of relocation variables for more agents; it can extend `config_env` in a follow-up.

The shipped [KAPE Target/Module](../deploy/kape) and [Velociraptor artifact](../deploy/velociraptor) produce trees this command understands — collect fleet-wide with the tool you have, seal and analyze with AgentDFIR.

## Out: the timeline where you already work

```sh
agentdfir report CASE-42.adfir --format timesketch   # timeline.timesketch.jsonl
agentdfir report CASE-42.adfir --format l2tcsv       # timeline.l2tcsv
```

**Timesketch JSONL** — one object per event with the required `message` / `datetime` / `timestamp_desc` keys plus flat, searchable AgentDFIR attributes (`event_type`, `agent_id`, `parent_agent_id`, `tool`, `mcp_server`, `command`, `network_destination`, `corroboration_state`, `source_path`, `source_line`, …). Import with the Timesketch web UI or `timesketch_importer`. Events with no parsable timestamp are omitted (Timesketch rejects them) and the count is printed.

**l2tcsv** — the classic 17-column log2timeline/Plaso format (`date,time,timezone,MACB,source,sourcetype,type,user,host,short,desc,version,filename,inode,notes,format,extra`), accepted by Timesketch, Autopsy, Magnet and spreadsheet triage. `filename` is the evidence's logical path and `inode` its line number, so any row leads straight back to the sealed artifact. Undated events keep a blank date rather than disappearing.

All exported strings are sanitized — terminal escapes and invisible Unicode from hostile transcripts are neutralized before they reach another tool.

See also [SIEM interop](siem-interop.md) for OCSF, SARIF and Sigma, and [forensic-suite interop](forensic-suite-interop.md) for Cellebrite UFDR, Magnet AXIOM, Plaso (in) and Autopsy.
