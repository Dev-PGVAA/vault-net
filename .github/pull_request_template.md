## Summary
- What changed and why:

## Verification
- [ ] `pnpm --dir web run build`
- [ ] `pnpm --dir web run check:design`
- [ ] `go test -count=1 -race ./...`
- [ ] `make build`

## Security Checklist
- [ ] No real credentials, subscription URLs, keys, or personal paths in code or tests
- [ ] No raw secrets echoed in `/api/*`, logs, exports, or MCP responses
- [ ] Fail-closed guarantees (`EgressGate`, `pf` kill switch, cage quarantine) preserved
