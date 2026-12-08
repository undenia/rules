# Contributing rules

Thank you for helping detect risky agent behaviour. This guide covers this
repository; the [main contributing guide](https://github.com/undenia/undenia/blob/main/CONTRIBUTING.md)
and the [Code of Conduct](https://github.com/undenia/.github/blob/main/CODE_OF_CONDUCT.md)
apply too.

## Writing a rule

1. Check that no existing rule already covers the behaviour. Improving a rule
   is often better than adding a new one.
2. Pick the directory: `agents/` for behaviour that applies on every platform,
   `linux/`, `windows/` or `macos/` otherwise.
3. Name the file `<prefix>_<behaviour>.yml` in lowercase, where the prefix is
   `agent_`, `linux_agent_`, `windows_agent_` or `macos_agent_`
   (for example `agents/agent_reads_ssh_private_key.yml`).
4. Follow [docs/FORMAT.md](docs/FORMAT.md). In particular:
   - a new random `id` (`python -c "import uuid; print(uuid.uuid4())"`), never
     reused or changed;
   - `status: experimental` for a new rule;
   - at least one `https://` reference (MITRE ATT&CK, OWASP, a public incident);
   - `logsource.kinds` limited to the SPEC.md kinds the rule really needs;
   - only fields that SPEC.md guarantees, the engine-provided `process`,
     `parent` and `context` fields, or optional members documented in SPEC.md;
   - realistic `falsepositives` and a `level` that matches the impact.
5. Add `tests/<same file name>.yml` with events that must match and events that
   must not, including the false positives you listed.
6. Run the checks below and open a pull request.

## Quality bar

- **Precise**: a rule that fires on routine development work will be disabled
  by users. Prefer filters (`and not ...`) for known legitimate tools.
- **Robust**: think about the variants an agent may use (`sh -c`, PowerShell,
  full paths, Windows separators, upper case).
- **Portable**: regular expressions stay in the RE2/Rust subset (no lookaround,
  no backreferences). The validator enforces it.
- **Private**: no real secret, customer host name, user name or personal data
  in rules or tests. Use `example.com` and the documentation IP ranges.

## Checks

```bash
python -m pip install --require-hashes -r requirements.txt
python tools/validate.py -v
python -m unittest discover -s tools
```

The same checks run in CI on every pull request, together with the DCO check.
Changes to `tools/` must keep `ruff check` and `ruff format --check` clean
(configuration in `ruff.toml`).

## Changing a rule

- Keep the `id`. Update `modified` when the detection logic changes.
- Promote `experimental` to `test`, then `stable`, once the rule has run in real
  deployments without unexpected false positives.
- To retire a rule, set `status: deprecated` and explain why in the
  description; remove it in a later release.

## Sign-off

Every commit must be signed off under the
[Developer Certificate of Origin](https://developercertificate.org/):

```bash
git commit -s -m "agents: detect reading of browser cookies"
```

The sign-off must match the commit author. Use the directory or `tools`,
`schema`, `docs`, `ci` as the commit prefix.
