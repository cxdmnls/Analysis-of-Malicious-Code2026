# Bundled public rule sources

The public rules are pinned snapshots so a clean checkout can scan without downloading a second ruleset.

## Yara-Rules/rules

- Repository: https://github.com/Yara-Rules/rules
- Revision: `0f93570194a80d2f2032869055808b0ddcdfb360`
- Included categories: `malware/`, `maldocs/`, and `webshells/`
- License declared by the upstream snapshot: GPL-2.0-or-later
- Compatibility note: `MALW_AZORULT.yar` calls the optional `cuckoo` module. The loader removes that mutex-only alternative and its import, preserving the PE, string, and code-constant conditions. The upstream file remains unchanged.
- Local compilation check: 435 source files compiled, 0 failures with the project's installed yara-python version.

## SigmaHQ/sigma

- Repository: https://github.com/SigmaHQ/sigma
- Revision: `f76bd016a2a63de3c87ac88324b4a875ae137435`
- Included categories: Windows process creation/access/tampering, file access, registry set/events, network connections, and DNS queries
- License: Detection Rule License 1.1, as declared by the upstream repository
- Sigma YAML files are converted to SQLite queries on first use and cached under the local compiled-rules directory.
- Local conversion check: 1,718 source files converted, 0 failures with the project's installed pySigma SQLite backend.

The task preparation report records loaded counts and any conversion failures for the running environment. The counts above describe the current project environment and pinned snapshots.
