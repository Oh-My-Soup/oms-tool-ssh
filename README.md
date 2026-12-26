# oms-tool-ssh

SSH tool for [OMS](https://github.com/Oh-My-Soup/oms-next). It manages named SSH sessions and runs remote commands, checking host keys against `known_hosts`. It works on Linux, macOS and Windows.

## Use

```bash
oms-next module enable ssh --apply
```

It exposes one tool, `ssh`, with the operations `connect`, `disconnect`, `list`, `forward`, `unforward` and `exec`. Credentials are passed as secret handle IDs; raw passwords and keys are rejected.

The enable command also adds `ssh` to the `tools` config key.

Terminal control sequences, such as colors, are removed from the output of remote commands.

Each call asks for access to exactly the host it connects to, so the approval prompt shows it. `exec` and `forward` ask for the host of the session they use. Jump hosts and the targets of port forwards are shown too. A remote forward (`-R`) always shows its target, because the server can then reach that address from your machine.

`connect` works only with hosts in your `~/.ssh/known_hosts`. The host key is asked from the server with `ssh-keyscan` and compared, and `ssh` checks it again on every connection. To add a host, connect to it once with `ssh`. A host behind a `ProxyJump` is not asked first, so only `ssh` checks its key. The login uses your SSH agent, or a default key without a passphrase.

The tool runs the OpenSSH client of the system: `/usr/bin/ssh` on Linux and macOS, and `System32\OpenSSH\ssh.exe` on Windows, or else the first `ssh.exe` in `PATH`. On Windows the agent is the `ssh-agent` service, unless `SSH_AUTH_SOCK` names another one.

If a command does not end in time or the connection breaks, the call reports that the outcome is unknown, because the command may still run.

With `--auto-approve` or `--yolo` nobody is asked, so only hosts in the [`ssh_hosts`](https://github.com/Oh-My-Soup/oms-next/blob/main/docs/cli.md#ssh-hosts-and-browser-origins) config key can be reached. Remote forwards (`-R`) are refused then, and those in `~/.ssh/config` are left out.

`oms-next` reads host aliases from `~/.ssh/config`, with `HostName`, `User`, `Port`, `ProxyJump` and port forwards.

Current limitations:

- `oms-next` has no credential broker, so key and password handles return an error. `IdentityFile` is not used either: the login uses the agent or a default key.
- A password handle cannot be used together with `ProxyJump`, because the jump host could receive the password.

## Sandbox

The OpenSSH client runs without a sandbox, with your access to files and the network. It needs files that the sandbox hides: your `known_hosts`, your default keys, and the user and resolver settings of the system.

Other limits still apply. The client gets a clean environment and reads no `ssh_config` file itself. It starts no proxy or local command, forwards no agent, and accepts only host keys from `known_hosts`. A timeout or cancellation kills it with all processes it started.

`OpenSshExecutionMode::OsConfined` runs the client in the sandbox of the system. On Linux and macOS it can then read only the workspace and the system libraries, so most connections fail. On Windows it is refused.

## Permissions

- Processes: the OpenSSH client, with network access
- Network: the host of the call. The manifest declares the placeholder `tcp://ssh-target:22`, which is all that a separately confined module gets

## Development

Requires Rust 1.100.1. Clone `oms-contracts` and `oms-platform` next to this repo.

```bash
cargo test
```

## License

[MIT](LICENSE)
