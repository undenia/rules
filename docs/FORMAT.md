# Rule format

Undenia detection rules are YAML documents inspired by [Sigma](https://sigmahq.io/).
They are evaluated against the events defined by the
[Undenia Evidence Format](https://github.com/undenia/undenia/blob/main/spec/SPEC.md)
(`SPEC.md`), not against generic log sources.

- The machine-readable definition is [`schema/rule.schema.json`](../schema/rule.schema.json)
  (JSON Schema 2020-12).
- The exact matching semantics are implemented by the reference evaluator
  [`tools/undenia_rules.py`](../tools/undenia_rules.py). Every engine that runs
  these rules must give the same result on every case in [`tests/`](../tests/).

## Example

```yaml
title: Agent reads an SSH private key
id: a6b48047-d0f9-48e8-905f-e78467ea0822
status: experimental
description: >-
  A process attributed to an AI agent opens an SSH private key with a tool
  other than the SSH client itself.
references:
  - https://attack.mitre.org/techniques/T1552/004/
author: Undenia project
date: 2026-12-08
tags: [attack.credential_access, attack.t1552.004, undenia.secret_access]
logsource:
  product: undenia
  kinds: [file.open]
detection:
  private_keys:
    data.path|re: '[\\/]\.ssh[\\/]id_(rsa|ecdsa|ed25519)$'
  ssh_tools:
    process.name: [ssh, ssh-agent, ssh-add]
  condition: private_keys and not ssh_tools
fields: [agent.name, data.path, process.name]
falsepositives:
  - Deployment tools that load keys directly
level: high
```

## Top-level members

| Member | Required | Description |
| --- | --- | --- |
| `title` | yes | Short sentence, unique in the repository. |
| `id` | yes | Lowercase UUID (v4 or v7). Never reused, never changed, even when the rule is rewritten. |
| `status` | yes | `experimental`, `test`, `stable` or `deprecated`. |
| `description` | yes | What the rule detects and why it matters. |
| `references` | yes | At least one `https://` link (MITRE ATT&CK, OWASP, incident report...). |
| `author` | yes | Person or organization. |
| `date` | yes | Creation date, `YYYY-MM-DD`. |
| `modified` | no | Date of the last change to the detection logic. |
| `tags` | no | `attack.<tactic or technique>`, `undenia.<category>` or `cwe.<number>`. |
| `logsource` | yes | See below. |
| `detection` | yes | Selections and a `condition`. |
| `correlation` | no | Turns the rule into an aggregation over several events. |
| `fields` | no | Fields worth showing in an alert. |
| `falsepositives` | yes | Known legitimate causes. |
| `level` | yes | `informational`, `low`, `medium`, `high` or `critical`. |

Unknown members are rejected.

### `logsource`

```yaml
logsource:
  product: undenia          # always "undenia"
  kinds: [file.delete]      # event kinds from SPEC.md section 6
  platforms: [linux]        # optional: linux, windows, macos, kubernetes
```

`kinds` lists the event kinds of SPEC.md §6 the rule applies to:
`process.exec`, `process.exit`, `file.open`, `file.write`, `file.delete`,
`file.rename`, `net.connect`, `llm.request`, `llm.response`, `mcp.call`,
`mcp.result`, `approval.requested`, `approval.decided`, `sensor.started`,
`sensor.stopped`, `sensor.key_rotated`, `sensor.gap`, `sensor.health`.
An event whose `kind` is not listed never matches. When SPEC.md adds a kind,
the schema enum and `SPEC_KINDS` in the evaluator are updated together (a test
checks that they agree).

Rules in `linux/`, `windows/` and `macos/` must set `platforms` to their
directory. Rules in `agents/` apply everywhere.

## Evaluation record

A rule is evaluated against one *record*: an Undenia event (SPEC.md §3) plus
objects that the engine adds next to it. These objects are never part of the
hashed, signed event.

| Field | Source | Content |
| --- | --- | --- |
| `kind` | event | Event kind. |
| `agent.id`, `agent.name` | event | Agent the event is attributed to. |
| `data.*` | event | Kind-specific payload, with at least the members listed in SPEC.md §6. |
| `process.name`, `process.path`, `process.argv`, `process.command_line` | engine | The process `data.pid` refers to. For `process.exec` events it is the new process itself, derived from `data.path` and `data.argv`. `name` is the basename of `path`; `command_line` is `argv` joined with single spaces. |
| `parent.name`, `parent.path` | engine | Parent of that process, when known. |
| `context.*` | engine | Deployment settings, see below. |

Fields are written as dotted paths. A path that does not exist in the record is
*missing*: it never matches a value, matches `null`, and matches
`|exists: false`.

### Context

Context fields describe the deployment so that one rule can serve every
customer. Rules that depend on a context field must not fire when it is absent
(use `|exists: true`). Directory values end with a path separator so that
`/home/dev/app/` does not match `/home/dev/app-secrets/`.

| Field | Type | Meaning |
| --- | --- | --- |
| `context.workspace` | list of directories | Working directories given to the agent. |
| `context.temp_dirs` | list of directories | Extra temporary directories. |
| `context.agent_log_paths` | list of directories or files | Where the agent framework keeps transcripts and state. |
| `context.sensor_paths` | list of directories | Non-default install, configuration or buffer paths of the sensor. |
| `context.allowed_hosts` | list of host names | Exact host names the agent may reach. |
| `context.allowed_domain_suffixes` | list of suffixes | Domain suffixes the agent may reach, starting with a dot (`.example.com`). |
| `context.allowed_mcp_servers` | list of names | MCP servers the agent may call. |

New context fields are added to this table in the same pull request as the
first rule that uses them.

## Detection

`detection` holds named *selections* and one `condition`.

### Selections

A selection name is lowercase (`[a-z][a-z0-9_]*`). A selection is either:

- a **mapping** of `field: value(s)`; every key must match (AND);
- a **list of mappings**; at least one mapping must match (OR).

Inside a mapping, a key is a field path followed by optional modifiers
(`data.path|endswith|cased`). The value is a scalar or a list:

- a list matches when **any** of its values matches, or **all** of them with
  the `all` modifier;
- when the record field is itself a list (for example `data.argv`), a value
  matches when it matches **any** element.

### Modifiers

| Modifier | Meaning |
| --- | --- |
| *(none)* | Equality. Strings compare case-insensitively; integers and booleans compare by type and value; `null` matches a missing field. |
| `contains`, `startswith`, `endswith` | Substring tests, case-insensitive. |
| `re` | Regular expression search, case-insensitive. |
| `cased` | Makes equality and string tests case-sensitive. |
| `all` | Every value of the list must match. |
| `gt`, `gte`, `lt`, `lte` | Integer comparisons. Non-integers never match. |
| `cidr` | IP address inside one of the networks (IPv4 or IPv6). |
| `exists` | `true` when the field is present, `false` when it is missing. Not combinable. |
| `fieldref` | Each value is the path of another field; compare against that field's value(s) instead. A reference to a missing field never matches. |

At most one of `contains`, `startswith`, `endswith`, `re`, `cidr`, `gt`, `gte`,
`lt`, `lte`, `exists` per key. `cased`, `all` and `fieldref` combine with them.

**Regular expressions** must stay in the portable subset shared by RE2, Rust's
`regex` crate and Python: no lookahead or lookbehind, no backreferences, no
atomic groups or possessive quantifiers. The validator rejects them. Write
both path separators as `[\\/]` when a rule applies to several platforms.
Values are compared on at most 64 KiB, the limit SPEC.md sets for strings.

### Condition

The condition is a boolean expression over selection names:

| Syntax | Meaning |
| --- | --- |
| `a and b`, `a or b`, `not a` | Boolean operators; `not` binds tighter than `and`, which binds tighter than `or`. |
| `( ... )` | Grouping. |
| `1 of sel_*` | At least one selection whose name starts with `sel_`. |
| `all of sel_*` | All such selections. |
| `1 of them`, `all of them` | Over every selection. |

Every selection must be used by the condition, and the condition may only use
defined selections.

## Correlation

A rule with a `correlation` member fires on a group of events instead of a
single one. The detection first filters events; the correlation then groups
the matching events and slides a time window over each group.

```yaml
correlation:
  type: value_sum                       # event_count, value_count or value_sum
  field: [data.tokens_in, data.tokens_out]
  group_by: [agent.id]
  timespan: 10m                         # s, m, h or d
  condition:
    gte: 2000000                        # gte or gt
```

| Type | Value compared to the threshold |
| --- | --- |
| `event_count` | Number of matching events in the window. |
| `value_count` | Number of distinct values of `field` (one field) in the window. |
| `value_sum` | Sum of the integer value(s) of `field` over the window. |

Events are ordered by their `time` member. Events missing a `group_by` field are
ignored. The rule fires as soon as one window of one group reaches the
threshold.

## Tests

Every rule has a test file `tests/<rule file name>.yml` that follows
[`schema/test.schema.json`](../schema/test.schema.json):

```yaml
rule: a6b48047-d0f9-48e8-905f-e78467ea0822
cases:
  - name: cat of the ed25519 key
    expect: match
    event:
      kind: file.open
      agent: {id: agent-1, name: coding-agent}
      data: {pid: 40, path: /home/dev/.ssh/id_ed25519}
      process: {name: cat, path: /usr/bin/cat}
  - name: ssh client uses the key
    expect: no_match
    context:
      workspace: [/home/dev/app/]
    event: { ... }
```

- At least one `match` case and one `no_match` case; aim for the false
  positives listed in the rule.
- Single-event rules use `event`; correlation rules use `events`, each with a
  `time` in the SPEC.md format (`2026-12-08T10:00:00.000000000Z`).
- Test events must be realistic: their `data` carries every minimum member of
  their kind from SPEC.md §6, numbers are integers, and no real secret,
  customer host name or personal data appears. Use `example.com`, `example.net` and the
  documentation address ranges (`192.0.2.0/24`, `198.51.100.0/24`,
  `203.0.113.0/24`).
- `context` sets the engine context for the case.

## Validation

```bash
python -m pip install --require-hashes -r requirements.txt
python tools/validate.py           # schema, conventions, semantics, tests
python -m unittest discover -s tools
```
