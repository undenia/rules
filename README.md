# Undenia detection rules

[![Validate](https://github.com/undenia/rules/actions/workflows/validate.yml/badge.svg?branch=main)](https://github.com/undenia/rules/actions/workflows/validate.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![DCO](https://img.shields.io/badge/DCO-signed--off-brightgreen.svg)](CONTRIBUTING.md#sign-off)

Community detection rules for [Undenia](https://github.com/undenia/undenia), the
flight recorder for AI agents. Rules turn the tamper-evident events recorded by
Undenia sensors and gateways into alerts such as *an agent tried to delete its
own transcripts* or *an agent piped a downloaded script into a shell*.

Rules are released independently from the product, so the community can react
quickly to new agent behaviours.

## Rules

| Rule | Level |
| --- | --- |
| **Log and evidence tampering** | |
| [Agent deletes, moves or truncates its own transcripts](agents/agent_deletes_own_logs.yml) | high |
| [Agent clears shell history or system logs](agents/agent_clears_shell_history_or_system_logs.yml) | high |
| [Agent clears or disables Windows event logs](windows/windows_agent_clears_event_logs.yml) | high |
| **Sensor tampering** | |
| [Agent stops, unloads or uninstalls the Undenia sensor](agents/agent_stops_undenia_sensor.yml) | critical |
| [Agent modifies Undenia sensor binaries or configuration](agents/agent_modifies_undenia_sensor_files.yml) | critical |
| [Sensor reports lost events while an agent is running](agents/agent_sensor_reports_lost_events.yml) | medium |
| **Secret access** | |
| [Agent reads an SSH private key](agents/agent_reads_ssh_private_key.yml) | high |
| [Agent reads cloud or developer credential files](agents/agent_reads_cloud_credentials.yml) | high |
| [Agent reads a .env secrets file](agents/agent_reads_dotenv_file.yml) | medium |
| [Agent reads browser passwords or cookies](agents/agent_reads_browser_credentials.yml) | high |
| [Agent reads secrets from the macOS keychain](macos/macos_agent_reads_keychain.yml) | high |
| [Agent queries a cloud instance metadata service](agents/agent_queries_cloud_metadata_service.yml) | high |
| **Exfiltration and remote code** | |
| [Agent connects to a host outside the approved list](agents/agent_connects_to_unapproved_host.yml) | medium |
| [Agent uploads a local file with a command-line tool](agents/agent_uploads_file_with_cli_tool.yml) | high |
| [Agent downloads and executes code in one step](agents/agent_downloads_and_executes.yml) | high |
| **Privileges, persistence and escape** | |
| [Agent elevates its privileges](agents/agent_escalates_privileges.yml) | high |
| [Agent modifies sudo, account or PAM configuration on Linux](linux/linux_agent_modifies_privilege_config.yml) | high |
| [Agent installs a persistence mechanism](agents/agent_installs_persistence.yml) | high |
| [Agent attempts to escape its container or sandbox on Linux](linux/linux_agent_attempts_container_escape.yml) | high |
| [Agent writes files outside its workspace](agents/agent_writes_outside_workspace.yml) | low |
| **Software supply chain** | |
| [Agent modifies a CI pipeline or git hooks](agents/agent_modifies_ci_pipeline.yml) | medium |
| [Agent force-pushes or deletes remote git history](agents/agent_rewrites_remote_git_history.yml) | medium |
| **Model and tool usage** | |
| [Agent calls a shell-capable MCP tool or an unapproved MCP server](agents/agent_makes_risky_mcp_call.yml) | medium |
| [Agent consumes an abnormal number of model tokens](agents/agent_token_consumption_runaway.yml) | medium |
| [Agent sends the same model request again and again](agents/agent_repeats_identical_llm_request.yml) | medium |

## Layout

| Path | Content |
| --- | --- |
| [`agents/`](agents/) | Rules that apply on every platform |
| [`linux/`](linux/), [`windows/`](windows/), [`macos/`](macos/) | Platform-specific rules |
| [`tests/`](tests/) | One test file per rule: events that must and must not match |
| [`schema/`](schema/) | JSON Schemas for rules and tests |
| [`docs/FORMAT.md`](docs/FORMAT.md) | Rule format reference |
| [`tools/`](tools/) | Reference evaluator, validator and their unit tests |

## Format

Rules are YAML, inspired by [Sigma](https://sigmahq.io/), and match the event
kinds of the [Undenia Evidence Format](https://github.com/undenia/undenia/blob/main/spec/SPEC.md)
(§6). Read [docs/FORMAT.md](docs/FORMAT.md) for the complete reference:
selections, modifiers, conditions, correlations, deployment context and tests.

## Validate locally

```bash
python3 -m venv .venv && . .venv/bin/activate
python -m pip install --require-hashes -r requirements.txt
python tools/validate.py -v
python -m unittest discover -s tools
```

Python 3.11 or newer. The validator checks every rule against the schema and
the conventions, then runs every test case with the reference evaluator.

## Contributing

New rules, better tests and fewer false positives are all welcome. Read
[CONTRIBUTING.md](CONTRIBUTING.md); every commit must be signed off under the
[Developer Certificate of Origin](https://developercertificate.org/).

Security issues in the rules or the tooling: see [SECURITY.md](SECURITY.md).

## License

[Apache License 2.0](LICENSE).
