# Undenia detection rules

Community detection rules for [Undenia](https://github.com/undenia/undenia), in a Sigma-compatible format. Rules turn raw sensor events into alerts such as *an agent tried to delete its own logs*.

## Layout

| Path | Rules for |
| --- | --- |
| [`agents/`](agents/) | Agent behaviour on any platform (log tampering, sensor tampering, secret access, sandbox escape) |
| [`linux/`](linux/) | Linux-specific events |
| [`windows/`](windows/) | Windows-specific events |
| [`macos/`](macos/) | macOS-specific events |

Rules are released independently from the product, so the community can respond quickly to new agent behaviours.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). All commits must be signed off (DCO).

## License

Apache License 2.0.
