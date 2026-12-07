# Contributing rules

1. One rule per file, named `<platform>_<behaviour>.yml` in lowercase.
2. Each rule needs a unique `id` (UUID), a `level` (`informational`, `low`, `medium`, `high`, `critical`) and at least one reference.
3. Add a test: an example event that must match, and one that must not, under `tests/`.
4. Explain likely false positives in `falsepositives`.
5. Sign off every commit (`git commit -s`), as described in the [main contributing guide](https://github.com/undenia/undenia/blob/main/CONTRIBUTING.md).
