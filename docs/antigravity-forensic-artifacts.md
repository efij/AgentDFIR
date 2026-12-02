# Antigravity Forensic Artifacts

*Where Google Antigravity stores evidence on disk, which of it AgentDFIR
collects, and what an investigator can still read without a decoder. Checked
against real installs of the desktop app 2.36.0 and `agy` 1.5.20 on macOS and
Ubuntu; see
[Evidence](#evidence) for what each path rests on.*

Part of [AgentDFIR](https://efij.github.io/AgentDFIR/), open-source DFIR
for AI agents.

## What Antigravity is

Antigravity is three programs that share one parent directory, `~/.gemini/`:

- **`agy`**, the command-line agent, a single binary. It keeps its data in
  `~/.gemini/antigravity-cli/`.
- **The desktop app**, an Electron application (a desktop program built on
  Chromium and Node.js). It keeps its agent data in `~/.gemini/antigravity/`
  and its Chromium profile (cookies, local storage, window state) in the
  operating system's per-user application-data directory.
- **The Antigravity IDE**, the separate VS Code-fork product that carried the
  Antigravity name before version 2.0. It was installed on none of the
  machines surveyed, and its rows rest on the desktop app's bundle and public
  reports. It keeps data in `~/.gemini/antigravity-ide/` and in an
  application-data directory named `Antigravity IDE`.

`agy` and the desktop app run the same backend and write the same kind of
conversation store, each into its own directory. Both also read one shared
configuration directory, `~/.gemini/config/`.

`~/.gemini/` is also Gemini CLI's directory. The two products are different:
Gemini CLI's transcripts are under `~/.gemini/tmp/`, which the `gemini-cli`
product collects and this product does not.

## Detection

AgentDFIR detects Antigravity by the presence of any one of these, with no
binary needed and nothing executed:

- `~/.gemini/antigravity/` (the desktop app)
- `~/.gemini/antigravity-cli/` (`agy`)
- `~/.gemini/antigravity-ide/` (the IDE)
- the IDE's application-data directory: `~/Library/Application Support/Antigravity IDE`
  (macOS), `~/.config/Antigravity IDE` (Linux) or `~/AppData/Roaming/Antigravity IDE` (Windows)
- an `agy` or `antigravity` binary on the `PATH` (its hash is recorded; it is
  never run)

A profile that has only `~/.gemini/tmp/` is Gemini CLI's and does not detect
Antigravity. The first directory in the list is the desktop app's, so the
manifest's `${CONFIG_ROOT}` is `~/.gemini/antigravity/`; every other path
starts at `${PROFILE_ROOT}`, the user's profile directory.

In the tables below `~` is the profile directory, and `~/.gemini/antigravity`
is written out where the manifest says `${CONFIG_ROOT}`.

## Collection

```sh
# Current user
agentdfir collect --product antigravity

# All users / offline image
agentdfir collect --product antigravity --path /mnt/image/Users/suspect

# Verify integrity afterwards
agentdfir verify <case>.adfir
```

The manifest lists what to take; there is no exclude list. Each table row is
a rule: its id names the surface (`app_`, `cli_`, `ide_`, or `config_` for the
shared directory), and a rule that differs by operating system ends in
`_macos`, `_linux` or `_windows`.

A rule that names a file or directory that does not exist on the host leaves
a record in the package with the status `NOT_PRESENT` and no content, so an
absent path is recorded, not silently skipped. This holds for a literal path
and for a `/**` directory rule; a rule with a `*` pattern, such as
`conversations/*.db`, records nothing when no file matches.

## Desktop app

### Agent data: `~/.gemini/antigravity/`

| Rule | Path | Category |
|---|---|---|
| `antigravity.app_conversations` | `~/.gemini/antigravity/conversations/*.db`<br>`~/.gemini/antigravity/conversations/*.db-wal`<br>`~/.gemini/antigravity/conversations/*.db-shm` | agent_session |
| `antigravity.app_summaries` | `~/.gemini/antigravity/conversation_summaries.db`<br>`~/.gemini/antigravity/conversation_summaries.db-wal`<br>`~/.gemini/antigravity/conversation_summaries.db-shm` | agent_session |
| `antigravity.app_brain` | `~/.gemini/antigravity/brain/**` | agent_session |
| `antigravity.app_annotations` | `~/.gemini/antigravity/annotations/**` | agent_session |
| `antigravity.app_state` | `~/.gemini/antigravity/antigravity_state.pbtxt`<br>`~/.gemini/antigravity/agyhub_summaries_proto.pb`<br>`~/.gemini/antigravity/installation_id` | product_state |
| `antigravity.app_daemon` | `~/.gemini/antigravity/daemon/**`<br>`~/.gemini/antigravity/presence/**` | product_state |
| `antigravity.app_sidecar_data` | `~/.gemini/antigravity/sidecar_data/**` | product_state |
| `antigravity.app_scratch` | `~/.gemini/antigravity/scratch/**` | product_state |
| `antigravity.app_builtin` | `~/.gemini/antigravity/builtin/**` | agent_definitions |
| `antigravity.app_crashes` | `~/.gemini/antigravity/crashes/**` | debug_logs |
| `antigravity.app_plugin_credentials` | `~/.gemini/antigravity/plugin_data/*/token.json` | credentials |

`builtin/**` holds the skills and plugins the product ships. They are taken
because a changed skill or plugin changes what the agent is told to do, the
same reason the Kiro, Claude Code and Codex manifests take their installed
skills and plugins. They are `agent_definitions`, the category those
manifests use for them.

### Chromium profile and logs, macOS

| Rule | Path | Category |
|---|---|---|
| `antigravity.app_state_macos` | `~/Library/Application Support/Antigravity/Local State`<br>`~/Library/Application Support/Antigravity/Preferences`<br>`~/Library/Application Support/Antigravity/Network Persistent State`<br>`~/Library/Application Support/Antigravity/app_storage.json`<br>`~/Library/Application Support/Antigravity/window_state.json`<br>`~/Library/Application Support/Antigravity/Local Storage/**`<br>`~/Library/Application Support/Antigravity/Session Storage/**`<br>`~/Library/Application Support/Antigravity/Partitions/*/Local Storage/**`<br>`~/Library/Application Support/Antigravity/Partitions/*/Session Storage/**`<br>`~/Library/Application Support/Antigravity/Partitions/*/Preferences`<br>`~/Library/Application Support/Antigravity/Partitions/*/Network Persistent State` | product_state |
| `antigravity.app_chromium_state_macos` | `~/Library/Application Support/Antigravity/.updaterId`<br>`~/Library/Application Support/Antigravity/DIPS`<br>`~/Library/Application Support/Antigravity/DIPS-wal`<br>`~/Library/Application Support/Antigravity/TransportSecurity`<br>`~/Library/Application Support/Antigravity/Trust Tokens`<br>`~/Library/Application Support/Antigravity/Trust Tokens-journal`<br>`~/Library/Application Support/Antigravity/Partitions/*/DIPS`<br>`~/Library/Application Support/Antigravity/Partitions/*/DIPS-wal`<br>`~/Library/Application Support/Antigravity/Partitions/*/TransportSecurity`<br>`~/Library/Application Support/Antigravity/Partitions/*/Trust Tokens`<br>`~/Library/Application Support/Antigravity/Partitions/*/Trust Tokens-journal` | product_state |
| `antigravity.app_credential_scope_macos` | `~/Library/Application Support/[Aa]ntigravity/credential-user-scope` | product_state |
| `antigravity.app_logs_macos` | `~/Library/Logs/Antigravity/**` | debug_logs |

### Chromium profile and logs, Linux

| Rule | Path | Category |
|---|---|---|
| `antigravity.app_state_linux` | `~/.config/Antigravity/Preferences`<br>`~/.config/Antigravity/Network Persistent State`<br>`~/.config/Antigravity/app_storage.json`<br>`~/.config/Antigravity/window_state.json`<br>`~/.config/Antigravity/Local Storage/**`<br>`~/.config/Antigravity/Session Storage/**`<br>`~/.config/Antigravity/Partitions/*/Local Storage/**`<br>`~/.config/Antigravity/Partitions/*/Session Storage/**`<br>`~/.config/Antigravity/Partitions/*/Preferences`<br>`~/.config/Antigravity/Partitions/*/Network Persistent State` | product_state |
| `antigravity.app_chromium_state_linux` | `~/.config/Antigravity/.updaterId`<br>`~/.config/Antigravity/DIPS`<br>`~/.config/Antigravity/DIPS-wal`<br>`~/.config/Antigravity/TransportSecurity`<br>`~/.config/Antigravity/Trust Tokens`<br>`~/.config/Antigravity/Trust Tokens-journal`<br>`~/.config/Antigravity/Partitions/*/DIPS`<br>`~/.config/Antigravity/Partitions/*/DIPS-wal`<br>`~/.config/Antigravity/Partitions/*/TransportSecurity`<br>`~/.config/Antigravity/Partitions/*/Trust Tokens`<br>`~/.config/Antigravity/Partitions/*/Trust Tokens-journal` | product_state |
| `antigravity.app_credential_scope_linux` | `~/.config/antigravity/credential-user-scope` | product_state |
| `antigravity.app_logs_linux` | `~/.config/Antigravity/logs/**` | debug_logs |

### Chromium profile and logs, Windows

| Rule | Path | Category |
|---|---|---|
| `antigravity.app_state_windows` | `~/AppData/Roaming/Antigravity/Preferences`<br>`~/AppData/Roaming/Antigravity/Network Persistent State`<br>`~/AppData/Roaming/Antigravity/Network/Network Persistent State`<br>`~/AppData/Roaming/Antigravity/app_storage.json`<br>`~/AppData/Roaming/Antigravity/window_state.json`<br>`~/AppData/Roaming/Antigravity/Local Storage/**`<br>`~/AppData/Roaming/Antigravity/Session Storage/**`<br>`~/AppData/Roaming/Antigravity/Partitions/*/Local Storage/**`<br>`~/AppData/Roaming/Antigravity/Partitions/*/Session Storage/**`<br>`~/AppData/Roaming/Antigravity/Partitions/*/Preferences`<br>`~/AppData/Roaming/Antigravity/Partitions/*/Network Persistent State`<br>`~/AppData/Roaming/Antigravity/Partitions/*/Network/Network Persistent State` | product_state |
| `antigravity.app_chromium_state_windows` | `~/AppData/Roaming/Antigravity/.updaterId`<br>`~/AppData/Roaming/Antigravity/DIPS`<br>`~/AppData/Roaming/Antigravity/DIPS-wal`<br>`~/AppData/Roaming/Antigravity/TransportSecurity`<br>`~/AppData/Roaming/Antigravity/Network/TransportSecurity`<br>`~/AppData/Roaming/Antigravity/Network/Trust Tokens`<br>`~/AppData/Roaming/Antigravity/Network/Trust Tokens-journal`<br>`~/AppData/Roaming/Antigravity/Partitions/*/DIPS`<br>`~/AppData/Roaming/Antigravity/Partitions/*/DIPS-wal`<br>`~/AppData/Roaming/Antigravity/Partitions/*/TransportSecurity`<br>`~/AppData/Roaming/Antigravity/Partitions/*/Trust Tokens`<br>`~/AppData/Roaming/Antigravity/Partitions/*/Trust Tokens-journal`<br>`~/AppData/Roaming/Antigravity/Partitions/*/Network/Trust Tokens`<br>`~/AppData/Roaming/Antigravity/Partitions/*/Network/Trust Tokens-journal` | product_state |
| `antigravity.app_credential_scope_windows` | `~/AppData/Roaming/[Aa]ntigravity/credential-user-scope` | product_state |
| `antigravity.app_logs_windows` | `~/AppData/Roaming/Antigravity/logs/**` | debug_logs |

### Browser cookies (opt-in, `--include-browser`)

The app's Chromium cookie database is collected only when the operator asks
for browser data with `--include-browser` (`collect`, `run`, `--import`,
`--image`) or `collect --product browser`, the same opt-in that browser
history uses. A default `collect --product antigravity` does not take it.
On Linux and Windows the profile's `Local State` moves behind the same
opt-in: on the Windows install it held the key the cookie values are
encrypted with, so a default package does not carry the key beside the
cookies. On macOS Chromium keeps that key in the Keychain rather than in
`Local State`, so there `Local State` stays in
`antigravity.app_state_macos`.

| Rule | Path | Category |
|---|---|---|
| `browser.antigravity_cookies_macos` | `~/Library/Application Support/Antigravity/Cookies`<br>`~/Library/Application Support/Antigravity/Cookies-journal`<br>`~/Library/Application Support/Antigravity/Partitions/*/Cookies`<br>`~/Library/Application Support/Antigravity/Partitions/*/Cookies-journal` | credentials |
| `browser.antigravity_cookies_linux` | `~/.config/Antigravity/Cookies`<br>`~/.config/Antigravity/Cookies-journal`<br>`~/.config/Antigravity/Partitions/*/Cookies`<br>`~/.config/Antigravity/Partitions/*/Cookies-journal`<br>`~/.config/Antigravity/Local State` | credentials |
| `browser.antigravity_cookies_windows` | `~/AppData/Roaming/Antigravity/Cookies`<br>`~/AppData/Roaming/Antigravity/Cookies-journal`<br>`~/AppData/Roaming/Antigravity/Network/Cookies`<br>`~/AppData/Roaming/Antigravity/Network/Cookies-journal`<br>`~/AppData/Roaming/Antigravity/Partitions/*/Cookies`<br>`~/AppData/Roaming/Antigravity/Partitions/*/Cookies-journal`<br>`~/AppData/Roaming/Antigravity/Local State` | credentials |

On Windows the cookie rule `browser.antigravity_cookies_windows` also lists `Network/Cookies`, where the real
install keeps the database; on macOS and Linux the install kept it in the
profile directory itself. On the Windows install of 2.36.0, `Cookies`,
`Trust Tokens` and `Network Persistent State` (each with a journal where it
has one) are under `Network\`, and the same `Network\` folder repeats under
`Partitions\<name>\` for `Network Persistent State` and `Trust Tokens`. The
profile's top level has `.updaterId`, `DIPS`, `Local State`, `Preferences` and
`app_storage.json`. The October install also showed a top-level
`Network Persistent State`, so both forms are listed. No `TransportSecurity` and no
`window_state.json` was seen on Windows; the rules list them because
macOS and Linux have them.

`app_chromium_state_<os>` takes the small Chromium files that record what the
app did and when: the updater identifier `.updaterId`, `DIPS` (Chromium's
bounce-tracking database) and its write-ahead log,
`TransportSecurity`, and `Trust Tokens` with its journal, at the top level and
under `Partitions/*/`. On Windows `Trust Tokens` and its
journal are under `Network/`, beside the cookie database, and not at the top
level, so the Windows rule lists the `Network/` forms (also under
`Partitions/*/Network/`) and no top-level form. `Network/TransportSecurity`
is listed beside the top-level one; neither was seen on Windows.

`app_credential_scope_<os>` takes `credential-user-scope`. It is in the
lower-case `antigravity` directory, not in `Antigravity`: on Linux that is
`~/.config/antigravity/`, a different directory from the profile; on macOS
and Windows the two spellings are one directory on a case-insensitive volume.
The macOS and Windows rules match `[Aa]ntigravity`, so the file is found
under either spelling (for example in a mounted image on a case-sensitive
volume) and recorded once; as a pattern, an absent file leaves no
`NOT_PRESENT` record. The Linux rule is the exact lower-case path. On the
Ubuntu install the file was 17 bytes with mode 0600 (the mode was seen there
only) and its content was not read; it is `high` because its name suggests a
credential scope.

## `agy` command-line agent

### Agent data: `~/.gemini/antigravity-cli/`

| Rule | Path | Category |
|---|---|---|
| `antigravity.cli_conversations` | `~/.gemini/antigravity-cli/conversations/*.db`<br>`~/.gemini/antigravity-cli/conversations/*.db-wal`<br>`~/.gemini/antigravity-cli/conversations/*.db-shm` | agent_session |
| `antigravity.cli_summaries` | `~/.gemini/antigravity-cli/conversation_summaries.db`<br>`~/.gemini/antigravity-cli/conversation_summaries.db-wal`<br>`~/.gemini/antigravity-cli/conversation_summaries.db-shm` | agent_session |
| `antigravity.cli_brain` | `~/.gemini/antigravity-cli/brain/**` | agent_session |
| `antigravity.cli_annotations` | `~/.gemini/antigravity-cli/annotations/**` | agent_session |
| `antigravity.cli_history` | `~/.gemini/antigravity-cli/history.jsonl` | prompt_history |
| `antigravity.cli_settings` | `~/.gemini/antigravity-cli/settings.json` | product_config |
| `antigravity.cli_hooks` | `~/.gemini/antigravity-cli/hooks.json` | agent_definitions |
| `antigravity.cli_state` | `~/.gemini/antigravity-cli/jetski_state.pbtxt`<br>`~/.gemini/antigravity-cli/jetbox_summaries_proto.pb`<br>`~/.gemini/antigravity-cli/installation_id` | product_state |
| `antigravity.cli_implicit` | `~/.gemini/antigravity-cli/implicit/**` | product_state |
| `antigravity.cli_cache` | `~/.gemini/antigravity-cli/cache/last_conversations.json`<br>`~/.gemini/antigravity-cli/cache/default_project_id.txt`<br>`~/.gemini/antigravity-cli/cache/onboarding.json`<br>`~/.gemini/antigravity-cli/cache/conversation_metadata.json`<br>`~/.gemini/antigravity-cli/cache/projects.json` | product_state |
| `antigravity.cli_updater` | `~/.gemini/antigravity-cli/updater/**`<br>`~/.gemini/antigravity-cli/last_check.timestamp` | product_state |
| `antigravity.cli_daemon` | `~/.gemini/antigravity-cli/daemon/**`<br>`~/.gemini/antigravity-cli/presence/**` | product_state |
| `antigravity.cli_builtin` | `~/.gemini/antigravity-cli/builtin/**` | agent_definitions |
| `antigravity.cli_logs` | `~/.gemini/antigravity-cli/log/**`<br>`~/.gemini/antigravity-cli/cli.log` | debug_logs |
| `antigravity.cli_crashes` | `~/.gemini/antigravity-cli/crashes/**` | debug_logs |
| `antigravity.cli_oauth_token` | `~/.gemini/antigravity-cli/antigravity-oauth-token` | credentials |
| `antigravity.cli_plugin_credentials` | `~/.gemini/antigravity-cli/plugin_data/*/token.json` | credentials |

`cli_updater` records when `agy` last checked for and applied an update.
`history.jsonl` is categorised `prompt_history`, like the prompt histories of
other products. `cli.log` is a link to the newest file in `log/`: a symbolic link is
recorded with its target and never followed, and on Windows, where it is a
hard link, it is an ordinary file and is collected like the log it names.

### Plugin secret store

When the operating system's keychain cannot be used, `agy` can keep plugin
secrets in a file under the user configuration directory. The directory name
is lower case, `antigravity`, and is separate from the app's `Antigravity`
profile on a case-sensitive file system. The macOS and Windows rules match
`[Aa]ntigravity`, so they find the file in either spelling and, on a
case-insensitive volume, record it once. Because that is a pattern, an
absent file leaves no `NOT_PRESENT` record for these rules (nor for
`app_credential_scope_<os>` above); the Linux rule is an exact path and does.

| Rule | Path | Category |
|---|---|---|
| `antigravity.cli_plugin_secrets_macos` | `~/Library/Application Support/[Aa]ntigravity/plugin-secrets.json` | credentials |

| Rule | Path | Category |
|---|---|---|
| `antigravity.cli_plugin_secrets_linux` | `~/.config/antigravity/plugin-secrets.json` | credentials |

| Rule | Path | Category |
|---|---|---|
| `antigravity.cli_plugin_secrets_windows` | `~/AppData/Roaming/[Aa]ntigravity/plugin-secrets.json` | credentials |

## Shared configuration: `~/.gemini/config/`

| Rule | Path | Category |
|---|---|---|
| `antigravity.config_settings` | `~/.gemini/config/config.json` | product_config |
| `antigravity.config_mcp` | `~/.gemini/config/mcp_config.json` | product_config |
| `antigravity.config_hooks` | `~/.gemini/config/hooks.json` | agent_definitions |
| `antigravity.config_projects` | `~/.gemini/config/projects/**` | product_config |
| `antigravity.config_instructions` | `~/.gemini/config/GEMINI.md`<br>`~/.gemini/config/AGENTS.md`<br>`~/.gemini/config/rules/**`<br>`~/.gemini/config/workflows/**`<br>`~/.gemini/config/global_workflows/**`<br>`~/.gemini/config/rules.json`<br>`~/.gemini/config/workflows.json` | agent_instructions |
| `antigravity.config_skills` | `~/.gemini/config/skills/**`<br>`~/.gemini/config/skills.json` | agent_definitions |
| `antigravity.config_agents` | `~/.gemini/config/agents.json` | agent_definitions |
| `antigravity.config_plugins` | `~/.gemini/config/plugins/**`<br>`~/.gemini/config/plugins.json` | agent_definitions |
| `antigravity.config_sidecars` | `~/.gemini/config/sidecars/**` | agent_definitions |
| `antigravity.config_state` | `~/.gemini/config/.migrated` | product_state |

`mcp_config.json` can embed environment variables and headers for MCP
servers, so it is `high` like the MCP files of other products. The rules for
`hooks.json`, `GEMINI.md`, `AGENTS.md`, `rules`, `workflows`,
`global_workflows` and `skills` look for names that the `agy` binary
documents; none of them was present on the real installs ([Evidence](#evidence)).

## Antigravity IDE

### Agent data: `~/.gemini/antigravity-ide/`

| Rule | Path | Category |
|---|---|---|
| `antigravity.ide_conversations` | `~/.gemini/antigravity-ide/conversations/*.db`<br>`~/.gemini/antigravity-ide/conversations/*.db-wal`<br>`~/.gemini/antigravity-ide/conversations/*.db-shm`<br>`~/.gemini/antigravity-ide/conversation_summaries.db`<br>`~/.gemini/antigravity-ide/conversation_summaries.db-wal`<br>`~/.gemini/antigravity-ide/conversation_summaries.db-shm` | agent_session |
| `antigravity.ide_annotations` | `~/.gemini/antigravity-ide/annotations/**` | agent_session |
| `antigravity.ide_brain` | `~/.gemini/antigravity-ide/brain/**` | agent_session |
| `antigravity.ide_knowledge` | `~/.gemini/antigravity-ide/knowledge/**`<br>`~/.gemini/antigravity-ide/knowledge.lock` | agent_session |
| `antigravity.ide_backup` | `~/.gemini/antigravity-backup/conversations/*.db`<br>`~/.gemini/antigravity-backup/conversations/*.db-wal`<br>`~/.gemini/antigravity-backup/conversations/*.db-shm`<br>`~/.gemini/antigravity-backup/conversation_summaries.db`<br>`~/.gemini/antigravity-backup/conversation_summaries.db-wal`<br>`~/.gemini/antigravity-backup/conversation_summaries.db-shm`<br>`~/.gemini/antigravity-backup/brain/**`<br>`~/.gemini/antigravity-backup/annotations/**` | agent_session |

### Application-data directory, macOS

| Rule | Path | Category |
|---|---|---|
| `antigravity.ide_state_macos` | `~/Library/Application Support/Antigravity IDE/User/globalStorage/state.vscdb`<br>`~/Library/Application Support/Antigravity IDE/User/globalStorage/state.vscdb-*`<br>`~/Library/Application Support/Antigravity IDE/User/workspaceStorage/*/state.vscdb` | product_state |
| `antigravity.ide_settings_macos` | `~/Library/Application Support/Antigravity IDE/User/settings.json` | product_config |
| `antigravity.ide_logs_macos` | `~/Library/Application Support/Antigravity IDE/logs/**` | debug_logs |
| `antigravity.ide_history_macos` | `~/Library/Application Support/Antigravity IDE/User/History/**` | file_checkpoints |

### Application-data directory, Linux

| Rule | Path | Category |
|---|---|---|
| `antigravity.ide_state_linux` | `~/.config/Antigravity IDE/User/globalStorage/state.vscdb`<br>`~/.config/Antigravity IDE/User/globalStorage/state.vscdb-*`<br>`~/.config/Antigravity IDE/User/workspaceStorage/*/state.vscdb` | product_state |
| `antigravity.ide_settings_linux` | `~/.config/Antigravity IDE/User/settings.json` | product_config |
| `antigravity.ide_logs_linux` | `~/.config/Antigravity IDE/logs/**` | debug_logs |
| `antigravity.ide_history_linux` | `~/.config/Antigravity IDE/User/History/**` | file_checkpoints |

### Application-data directory, Windows

| Rule | Path | Category |
|---|---|---|
| `antigravity.ide_state_windows` | `~/AppData/Roaming/Antigravity IDE/User/globalStorage/state.vscdb`<br>`~/AppData/Roaming/Antigravity IDE/User/globalStorage/state.vscdb-*`<br>`~/AppData/Roaming/Antigravity IDE/User/workspaceStorage/*/state.vscdb` | product_state |
| `antigravity.ide_settings_windows` | `~/AppData/Roaming/Antigravity IDE/User/settings.json` | product_config |
| `antigravity.ide_logs_windows` | `~/AppData/Roaming/Antigravity IDE/logs/**` | debug_logs |
| `antigravity.ide_history_windows` | `~/AppData/Roaming/Antigravity IDE/User/History/**` | file_checkpoints |

`state.vscdb` is the VS Code key-value store; it is collected and sealed and
its contents are not interpreted, as for Windsurf.

## Conversation stores: collected and sealed, not decoded

The conversation stores are collected and sealed, and AgentDFIR has no decoder
for them. As with Windsurf's Cascade stores (see
[Continue and Windsurf](ai-ide-products.md)), `analyze` reports each store
file (`conversations/<id>.db`, `conversation_summaries.db` and their `-wal`
and `-shm` files, for every surface) as one `session_meta` event with its
name, size and modification time, the session id `antigravity:<id>`, result
`unsupported:undocumented_format` (`unsupported:empty` for an empty file) and
a summary that says the content is UNSUPPORTED and preserved sealed. Nothing
is carved out of them. The `brain`, `annotations` and `history.jsonl` files
are sealed and not parsed, and `analyze` emits nothing for them.

Each conversation is a SQLite database, `conversations/<id>.db`, whose rows
hold protobuf messages. `conversation_summaries.db` is a second SQLite
database, with one row per conversation, and the `*.pb` state files are
protobuf as well. AgentDFIR has no decoder for any of them. The databases are collected and sealed with their
`-wal` and `-shm` files (SQLite's write-ahead log and its shared-memory index,
which hold writes not yet merged into the main file), so a later tool can
read them from the sealed package, and the originals are unchanged.

What an investigator can still read without a decoder:

- **File names and times.** The conversation id is in the name of
  `conversations/<id>.db`, `annotations/<id>.pbtxt`, `presence/<id>.lock`,
  and the `brain/<id>/` directory, and the package records each file's
  modification time. A conversation therefore has a
  count and a time range even though its content is not decoded.
- **`history.jsonl`** (`agy` only) is text: one JSON object per prompt with
  the prompt text, a timestamp in milliseconds and the workspace folder.
- **`brain/<id>/.system_generated/`** holds, per conversation, JSON-lines
  step logs (`logs/transcript.jsonl` and `logs/transcript_full.jsonl`) and a
  folder per tool step (`steps/`). These are text and are collected under the
  `brain` rules; AgentDFIR does not parse them.
- **`annotations/<id>.pbtxt`** is protobuf in its text form and holds the
  conversation title.
- **`cache/conversation_metadata.json`**, where present (seen on the Windows
  install of `agy` 1.3.5), is readable text: it lists each conversation with
  its title and a preview. `cache/projects.json` is taken too; it was not
  present on the installs checked.
- **The logs** (`cli.log`, `log/*.log`, and the app's `main.log` and
  `language_server.log`) are text with a timestamp on each line.

### Timestamps

The package records each file's modification time (`mtime_utc`). Inside the
files, the research supports only this:

- `history.jsonl` carries one timestamp per prompt, in milliseconds. The
  clock it counts from and its time zone are not established.
- The log files of `agy` and the backend use the glog format, whose lines
  start with a letter, then month, day and time (`MMDD HH:MM:SS.ffffff`):
  there is no year and no time zone in the stamp. The app's `main.log` uses
  `[YYYY-MM-DD HH:MM:SS.mmm]`; its time zone is not established either.


## Collected from a real install

`detect`, `collect --product antigravity`, `verify` and `analyze` were run on
three real installs of the desktop app 2.36.0 and `agy` 1.5.20, each used for
one conversation: macOS 26.6.2, Ubuntu 26.04.1 and Windows 11 Pro
(10.0.26300), all arm64. The desktop app was running during the runs on all three.

Before this product existed, `detect` on the same three installs reported
`Gemini CLI       detected` (the `~/.gemini` directory exists although Gemini
CLI is not installed) and nothing for Antigravity. `collect --product gemini`
acquired no file under a Gemini CLI rule and none of Antigravity: 0 files on
macOS and Windows, and on Ubuntu 56 files, all under the Linux host
persistence rules.

| Step | macOS | Ubuntu | Windows |
|---|---|---|---|
| `detect` | `Antigravity      detected`, with `~/.gemini/antigravity` and `~/.gemini/antigravity-cli` as its config directories | the same | the same |
| `collect --product antigravity` | exit 0; 181 files acquired, all under Antigravity rules; 0 failed | exit 0; 238 files acquired, 182 under Antigravity rules and 56 under the Linux host persistence rules; 1 failed, `/var/spool/cron/crontabs` (`ACCESS_DENIED`, a persistence rule, run without root) | exit 0; 179 files acquired, all under Antigravity rules; 2 failed, `Network\Cookies` and `Network\Cookies-journal` (`ERROR`: "The process cannot access the file because it is being used by another process", the running app holding them open) |
| `verify` | exit 0; `VERIFIED — no modifications detected` | the same | the same |
| `analyze` | exit 0; `Normalized: 0 events` (run before `analyze` reported the conversation stores; see [Conversation stores](#conversation-stores-collected-and-sealed-not-decoded)) | the same | the same |

So on Windows the cookie database is not collected while the app runs; the
failure is recorded in the package, and a collection made with the app closed
was not tried.

These runs predate the cookie opt-in: the `antigravity.app_cookies_<os>`
counts below are from the build that took cookies by default. The same files
are now taken by `browser.antigravity_cookies_<os>`, only with
`--include-browser`.

Files acquired under each rule that acquired any, counted from the package's
`manifest.jsonl` (records with status `OK`):

| Rule | macOS | Ubuntu | Windows |
|---|---|---|---|
| `antigravity.app_annotations` | 1 | 1 | 1 |
| `antigravity.app_brain` | 8 | 14 | 11 |
| `antigravity.app_builtin` | 46 | 46 | 46 |
| `antigravity.app_chromium_state_<os>` | 8 | 7 | 8 |
| `antigravity.app_conversations` | 1 | 1 | 1 |
| `antigravity.app_cookies_<os>` | 2 | 2 | 0 |
| `antigravity.app_crashes` | 1 | 1 | 1 |
| `antigravity.app_credential_scope_<os>` | 1 | 1 | 1 |
| `antigravity.app_daemon` | 2 | 2 | 2 |
| `antigravity.app_logs_<os>` | 2 | 2 | 2 |
| `antigravity.app_sidecar_data` | 2 | 2 | 2 |
| `antigravity.app_state` | 3 | 3 | 3 |
| `antigravity.app_state_<os>` | 22 | 22 | 21 |
| `antigravity.app_summaries` | 1 | 1 | 1 |
| `antigravity.cli_annotations` | 1 | 1 | 1 |
| `antigravity.cli_brain` | 11 | 8 | 7 |
| `antigravity.cli_builtin` | 46 | 46 | 46 |
| `antigravity.cli_cache` | 3 | 3 | 4 |
| `antigravity.cli_conversations` | 1 | 1 | 1 |
| `antigravity.cli_crashes` | 1 | 1 | 1 |
| `antigravity.cli_daemon` | 1 | 1 | 1 |
| `antigravity.cli_history` | 1 | 1 | 1 |
| `antigravity.cli_implicit` | 1 | 1 | 1 |
| `antigravity.cli_logs` | 2 and 1 link | 1 and 1 link | 3 |
| `antigravity.cli_settings` | 1 | 1 | 1 |
| `antigravity.cli_state` | 3 | 3 | 3 |
| `antigravity.cli_summaries` | 1 | 1 | 1 |
| `antigravity.cli_updater` | 3 | 3 | 3 |
| `antigravity.config_mcp` | 1 | 1 | 1 |
| `antigravity.config_projects` | 2 | 2 | 2 |
| `antigravity.config_settings` | 1 | 1 | 1 |
| `antigravity.config_state` | 1 | 1 | 1 |

The link under `antigravity.cli_logs` is `cli.log`, on macOS and Ubuntu a
symbolic link to a file in `log/`: it is recorded with its target and not
followed. On Windows `cli.log` is a hard link, so it is acquired as a file.

No other rule acquired a file. That covers every IDE rule (the IDE was
installed on none of the machines), the backup directory, and the rules for
the hooks files, the instruction, skill, agent and plugin files, the OAuth
token file and the plugin secrets file. `conversation_metadata.json` was
acquired on Windows only; it did not exist on the other two installs.

Some acquired files were empty (0 bytes) on all three installs:
`config/mcp_config.json`, `config/.migrated`, the one crash log in each data
directory, the `presence/` lock files, `last_check.timestamp`,
`updater/update.lock`, `builtin/keep.txt`, and Chromium `LOCK` and `-journal`
files.

Every other file left under the Antigravity directories after the runs was
one this page lists as not collected: the `agentapi` and `agy-node` programs
(`agentapi.bat` and `agy-node.cmd` on Windows), `lib/node_modules`,
`config/node_modules`, `cache/marketplaces`, the Chromium caches (on Windows
also `GrShaderCache` and `ShaderCache`), `Shared Dictionary`,
`declarative_performance_observer.db`, on Ubuntu `Dictionaries` and
`Crashpad`, and on Windows `lockfile` and `NetworkDataMigrated`.

`analyze` decodes none of the collected files. Since the
conversation stores are reported as UNSUPPORTED content (see
[Conversation stores](#conversation-stores-collected-and-sealed-not-decoded)),
its output says that conversations were collected and left unread; the
conversations themselves are in the sealed package, not in the analysis.

## What is deliberately not collected

These are left out because the manifest has no rule for them. The IDE
upgrade backup `~/.gemini/antigravity-backup/` and the IDE's `User/History/`
are taken (see the IDE tables). Shipped
programs and regenerable caches are not evidence of what a user or an agent
did, and some are large.

- Shipped binaries: `bin/` in each data directory (`agentapi`, `webm_encoder`
  and the like), the Electron profile's `bin/agy-node` wrapper, and a plugin's
  own program under `plugin_data/<plugin>/bin/`. Of `plugin_data`, only each
  plugin's `token.json` is collected: the manifest has no exclude list, and
  `plugin_data/**` would also take the plugin programs (tens of megabytes for
  the Google Docs plugin).
- Shipped libraries: `lib/` and `~/.gemini/config/node_modules/` (the sidecar
  SDK the app installs). They are code the product ships, not user activity.
- The plugin marketplace cache, `cache/marketplaces/`: a copy of the
  marketplace index and of downloaded plugins; the installed plugin is under
  `~/.gemini/config/plugins/`.
- Every Chromium cache directory in the app's profile (`Cache`, `Code Cache`,
  `GPUCache`, `DawnGraphiteCache`, `DawnWebGPUCache`, `GraphiteDawnCache`,
  `GPUPersistentCache`, `Shared Dictionary`, `Dictionaries`, `Crashpad`,
  `blob_storage`), at the top level and under `Partitions/*/`. They are
  regenerable and large.
- The `Singleton*` lock files and `declarative_performance_observer.db`
  (and its journal): process locks and a Chromium telemetry store, not
  evidence of agent activity.
- The IDE's extensions.
- Other Chromium and install files: `DevToolsActivePort` (Chromium's record
  of the local debugging port), and on Windows `lockfile`,
  `Network/NetworkDataMigrated`, `GrShaderCache` and `ShaderCache`, the
  profile's `bin/agy-node.cmd` and the data directory's `bin/agentapi.bat`.
- `~/.gemini/antigravity-cli/keybindings.json` (named by the settings
  documentation as the CLI's key bindings; not seen on a real install) and
  `~/.gemini/AGENTS.md` (an instruction file the `agy` binary also reads, in
  Gemini CLI's directory; not seen on a real install).
- `~/.cache/antigravity/staging` (the plugin marketplace's staging
  directory, empty on every install checked).
- Install and updater files on Windows: `AppData/Local/Programs/antigravity`
  (the program), `AppData/Local/antigravity-updater/installer.exe`, the empty
  `AppData/Local/antigravity` and `AppData/Local/agy/bin/agy.exe`.
- The program files themselves (the app bundle or install directory and the
  `agy` binary): only the `agy` and `antigravity` binaries found on the
  `PATH` are hashed.

A `brain/<id>/.system_generated/worktrees` directory (Git worktrees of the
project that the agent creates) is inside the `brain/**` rules and is
collected with them. The collector's standing skip of `node_modules`
directories and Git object stores applies to it and is recorded in the
package.

## Credentials

Rules in the `credentials` category, all `critical`:

- `antigravity.cli_oauth_token`: the file `agy` falls back to when the
  operating system keychain is not used.
- `antigravity.app_plugin_credentials` and
  `antigravity.cli_plugin_credentials`: a plugin's OAuth token
  (`plugin_data/<plugin>/token.json`).
- `antigravity.cli_plugin_secrets_<os>`: the plugin secret file above.
- `browser.antigravity_cookies_<os>`: the app's Chromium cookie database and
  its journal, and on Linux and Windows `Local State`. Collected only with
  `--include-browser`; see
  [Browser cookies](#browser-cookies-opt-in---include-browser).

`antigravity.app_credential_scope_<os>` is `product_state`, not `credentials`:
the file's content was not read, so it is not known to hold a secret.

Where Antigravity uses the operating system's store (the macOS Keychain, the
Linux Secret Service, the Windows Credential Manager), the secret is in that
store and not in any file these rules take. On the Windows install the app's
`Local State` file held a key that Chromium wraps with the user's Windows
data-protection key. On Linux and Windows it is collected only with
`--include-browser`, beside the cookies; on macOS it is `product_state`.

## Limitations

- Conversation content is sealed, not decoded: counts, times and the
  readable files above are the available record until a decoder exists.
- Most files are user-writable; a conversation store alone is weaker than one
  corroborated by endpoint evidence.
- A pre-2.0 IDE's VS Code profile under `<app data>/Antigravity/User/` is not
  covered: the IDE rules read `Antigravity IDE/User/`.
- The IDE rows rest on the desktop app's bundle and on public reports, not on
  a real install; see [Evidence](#evidence).
- Version drift: names changed between Antigravity 1.x and 2.x (the IDE moved
  from `~/.gemini/antigravity/` to `~/.gemini/antigravity-ide/`). On a pre-2.0
  host the IDE's conversations and brain directories under
  `~/.gemini/antigravity/` are taken by the desktop app rules. The IDE's
  `knowledge/` directory is taken only under `~/.gemini/antigravity-ide/`: no
  source says that a pre-2.0 IDE wrote it under `~/.gemini/antigravity/`.

## Evidence

Each row above rests on one of the kinds of evidence below. The
[research document for Antigravity](https://github.com/seanthegeek/doubleagent/blob/main/research/antigravity.md)
says, for each claim, whether it comes from a real install, from the app's
bundle or from a public report.

- **Real install, macOS, desktop app 2.36.0 and `agy` 1.5.20.** The macOS paths of the desktop app and of `agy` were surveyed and then collected with this product on a real install on macOS 26.6.2, each program used once. The desktop app's version, 2.36.0, is the one its own `main.log` records; `agy --version` prints 1.5.20. The survey read file and directory names and sizes only, never content. It is the source of the `~/.gemini/antigravity`, `~/.gemini/antigravity-cli` and `~/.gemini/config` rows, of the Chromium profile files in the macOS table (including the `Partitions/*/` files and `window_state.json`) and of `~/Library/Logs/Antigravity`.
- **Real install, Ubuntu, the same versions.** The Linux rows of the desktop app and of `agy` were also checked on a real install on Ubuntu 26.04.1 (arm64): the desktop app 2.36.0, unpacked from the vendor's tarball into `~/Antigravity-arm64` with no package, and `agy` 1.5.20 at `~/.local/bin/agy`. `window_state.json`, the `Partitions/*/` files and the app's `logs/` under `~/.config/Antigravity` were all seen there, and `credential-user-scope` was seen at `~/.config/antigravity/credential-user-scope`, a lower-case directory beside the profile; its content was not read. The Linux rows also rest on earlier real installs of October 2026 (Ubuntu, `agy` 1.3.4 and desktop app 2.23.1).
- **Real installs, Windows, 2.36.0 and 1.5.20, and October 2026.** The Windows rows were checked on a real install of the desktop app 2.36.0 (the version its `logs\main.log` records) and `agy` 1.5.20 (`agy.exe --version`, installed at `AppData\Local\agy\bin\agy.exe`) on Windows 11 Pro ARM64 (10.0.26300), each used once; names only were read, never content. That survey shows, under `AppData\Roaming\Antigravity`: `Network\Cookies` and its journal, `Network\Network Persistent State`, `Network\Trust Tokens` and its journal, the same `Network\` entries under `Partitions\<name>\` (without cookies), `.updaterId`, `DIPS`, `DIPS-wal`, `Local State`, `Preferences`, `app_storage.json`, `Local Storage`, `Session Storage`, `logs\main.log`, `logs\language_server.log` and `credential-user-scope` in the profile directory (its content was not read). It shows no top-level `Cookies`, `Network Persistent State` or `Trust Tokens`, no `TransportSecurity` and no `window_state.json`. `~\.gemini\antigravity-cli\cache\conversation_metadata.json` was present, and `cli.log` is a hard link to the newest `log\cli-*.log`. The desktop app's `conversation_summaries.db` had no `-wal` or `-shm` file. The Windows rows also rest on an earlier real install of October 2026 (Windows 11 ARM64 with `agy` 1.3.5 and desktop app 2.23.1), which listed a top-level `Network Persistent State`. The rules for `TransportSecurity`, `window_state.json` and the top-level and `Partitions\*\` cookie and `Trust Tokens` names that neither install showed are carried over from macOS and Linux and have not been seen on Windows.
- **Names taken from the shipped binary, not seen on a real install.** The rules for `hooks.json`, `GEMINI.md`, `AGENTS.md`, `rules`, `workflows`, `global_workflows`, `skills`, `skills.json`, `rules.json`, `plugins.json`, `agents.json` and `workflows.json` under `~/.gemini/config/`, for the legacy `~/.gemini/antigravity-cli/hooks.json`, and for `~/.gemini/antigravity-cli/cache/projects.json` use names that the research document reads from the `agy` binary. None of them existed on any of the real installs. `cache/conversation_metadata.json` was seen on the Windows install of October 2026.
- **Inferred paths.** The plugin secret file is named by a line in the log of `agy` 1.3.4 on Linux (`.config/antigravity/plugin-secrets.json`), but the file did not exist on that install. The macOS and Windows paths are inferred from the directory that Go's user-configuration function returns on those systems; the Windows install used the Credential Manager and wrote no such file. `antigravity-oauth-token` was seen on a Linux (Windows Subsystem for Linux) workstation of the research project and was absent on the Windows install, from the desktop app's directory on macOS, and from the real-install runs of this product.
- **The IDE: the app's bundle and public reports, no real install.** The Antigravity IDE was not installed on any machine surveyed. `~/.gemini/antigravity-ide/` is the directory the desktop app's bundle names as the IDE's data directory, and `conversations`, `brain` and `knowledge` inside it come from public reports. `~/.gemini/antigravity-backup/` is the backup the app's IDE install wizard takes of the IDE's data when it copies it; the bundle names it and public reports mention its `brain` directory, and the rule also takes the conversation databases, summaries and annotations that the research lists for every data directory. It was not present on any real install. The IDE's `User/History/` follows Kiro's rule for the same VS Code layout. The `Antigravity IDE` application-data directories come from public reports for Windows and Linux and from the naming convention alone for macOS. `User/settings.json`, `User/workspaceStorage/*/state.vscdb` and `logs/` under that directory follow the VS Code layout and were not seen for this product. Treat the IDE rows as expected locations, not confirmed ones.

## References

- [DoubleAgent research document for Antigravity](https://github.com/seanthegeek/doubleagent/blob/main/research/antigravity.md):
  per-claim evidence levels, record schemas and the install rounds.
- [Continue and Windsurf](ai-ide-products.md): the page whose "UNSUPPORTED
  content" wording this one compares itself with.
- [`.adfir` package spec](adfir-spec.md)
