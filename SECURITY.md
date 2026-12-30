# Security Policy

## Zero-Egress Architecture
`kreditoren-gate-cli` executes **100% locally** on Node.js >= 20 using only Node standard library modules (`node:crypto`, `node:fs`, `node:path`). It performs **zero outbound network requests**, loads **zero third-party runtime dependencies**, and enforces:

1. **XXE Protection:** Any XML containing `<!DOCTYPE` or `<!ENTITY` is rejected fail-closed before parsing.
2. **Bounded Input Guard:** Rejects XML payloads exceeding `2 MiB`.
3. **Workspace Jail (`fs.realpathSync`):** Rejects relative path traversal (`..`) and symlinks resolving outside the configured workspace root (`exit 2`).
4. **CWE-1236 Neutralization:** Prefixes spreadsheet formula triggers (`=`, `+`, `-`, `@`, `\t`, `\r`, `|`) in generated DATEV CSV exports.

## Reporting a Vulnerability
Please report security issues privately to `support@liebreichsoftware.com` (PGP/details via <https://liebreichsoftware.com/trust/>). We acknowledge reports within 24 hours.
