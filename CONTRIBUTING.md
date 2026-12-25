# Contributing to VaultNet

Contributions, bug reports, and security reviews are welcome.

## Development Setup

Requirements: macOS 13+, Xcode Command Line Tools, Go 1.26.4+, Node.js, and `pnpm`.

```sh
pnpm --dir web install --frozen-lockfile
make build
make test
```

Run the UI design linter after frontend changes:

```sh
pnpm --dir web run check:design
```

Use an isolated `VAULTNET_HOME` when testing changes against a live daemon so you do not modify your personal `~/.config/vaultnet` state:

```sh
VAULTNET_HOME=$(mktemp -d) ./vaultnet serve
```

## Non-Negotiable Invariants

Before opening a pull request, make sure your changes preserve these guarantees:

1. **Fail-closed Safeboxes:** Never introduce `DIRECT` fallbacks inside Safeboxes or cages.
2. **Strict `pf` rules:** Kill switch allow rules must bind to the exact TUN interface (`utun99`), never wildcard `utun*`.
3. **Zero secret echo:** Never return raw proxy passwords, UUIDs, REALITY keys, subscription URLs, or vault secrets in `/api/state`, diagnostic exports, logs, or MCP tool responses.
4. **Loopback-only daemon:** Keep the local control plane bound to loopback with `Origin` and session auth enforcement.
5. **No real credentials in tests or commits:** Use RFC 5737 documentation IPs (`198.51.100.0/24`, `203.0.113.0/24`) and synthetic test tokens only.
6. **English UI:** Keep user-facing UI strings, error messages, and CLI output in English.

## Pull Request Checklist

- `pnpm --dir web run build` and `pnpm --dir web run check:design` pass
- `go test -count=1 -race ./...` passes
- `make build` succeeds cleanly
- New behavior includes focused unit tests
