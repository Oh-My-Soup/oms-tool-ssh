# oms-tool-ssh

SSH tool for [OMS](https://github.com/Oh-My-Soup/oms-next). It manages named SSH sessions and runs remote commands, checking host keys against `known_hosts`.

## Use

```bash
oms-next module enable ssh --apply
```

It exposes one tool, `ssh`, with the operations `connect`, `disconnect`, `list`, `forward`, `unforward` and `exec`. Credentials are passed as secret handle IDs; raw passwords and keys are rejected.

The enable command also adds `ssh` to the `tools` config key.

Current limitations:

- `connect` always fails, so no other operation has a session to work on. `oms-next` grants access only to the placeholder host `ssh-target:22`, and the OpenSSH transport never obtains a server's host key to check.
- The OpenSSH transport does not open port forwards or use key and password handles.

## Permissions

- Processes: the OpenSSH client, with network access
- Network: `tcp://ssh-target:22` (the origin declared in the manifest)

## Development

Requires Rust 1.100.1. Clone `oms-contracts` and `oms-engine` next to this repo.

```bash
cargo test
```

## License

[MIT](LICENSE)
