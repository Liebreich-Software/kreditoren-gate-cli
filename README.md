# Kreditoren-Gate CLI & GitHub Action (`kreditoren-gate-cli@v1`)

**Zero-Egress German 2027 Incoming E-Rechnung Validator & IBAN-Swap CEO-Fraud Firewall** for CI/CD pipelines, ERP drop-folders, and accounting automation.

Since **1 January 2025** every German B2B company must receive structured **EN 16931** electronic invoices (XRechnung UBL 2.1 / UN/CEFACT CII / ZUGFeRD XML), and from **1 January 2027** mandatory B2B issuance kicks in for companies with `> €800,000` annual turnover (`§ 14 UStG`). Alongside schema bugs, **silent vendor IBAN swaps ("CEO / BEC Invoice Fraud")** inside incoming XML invoices represent one of the highest-impact accounts-payable risks.

`kreditoren-gate-cli` runs **100% locally in Node 20 with ZERO runtime dependencies and ZERO network calls** (`0` bytes leave your host or GitHub Runner):

- **Dual Syntax Parser:** Validates incoming **UBL 2.1 (`<Invoice>`)** & **UN/CEFACT CII D16B (`<CrossIndustryInvoice>`)** XML invoices (`BT-1`, `BT-2`, `BT-5`, `BT-10`, `BT-27`, `BT-31` EU/DE USt-IdNr, `BT-84` Payee IBAN).
- **Exact Integer-Cent EN 16931 Math:** Enforces `BR-CO-10` (line-item sum == `BT-106`) and `BR-CO-15` (`Net + Tax == Gross BT-112`) without floating-point rounding drift.
- **ISO 13616 Mod-97 IBAN Validation & CEO-Fraud Firewall:** Cross-checks every incoming vendor IBAN against your local `known-vendors.json` allowlist and fails with **`CFO_IBAN_FRAUD_ALERT` (`exit 1`)** on any silent vendor IBAN swap.
- **Hardened Against XML & Spreadsheet Exploits:** Fail-closed XXE (`<!DOCTYPE` / `<!ENTITY`) rejection, strict `fs.realpathSync` workspace jail (`exit 2`), and **`CWE-1236`-neutralized DATEV-ready semicolon CSV** (`kreditoren-datev-export.csv`) plus a **SHA-256 JSON audit ledger** (`kreditoren-audit-ledger.json`).

> **Note:** Technical deterministic pre-check & fraud firewall — not tax or legal advice (`§ 2 RDG` / `StBerG`).

---

## Quick Start: GitHub Action

```yaml
name: Incoming E-Rechnung & IBAN Fraud Firewall

on:
  pull_request:
    paths: ["invoices/**"]

jobs:
  kreditoren-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: Liebreich-Software/kreditoren-gate-cli@v1
        with:
          input-path: examples/clean
          vendors-file: examples/known-vendors.json
          output-dir: kreditoren-gate-audit
          fail-on-error: "true"
```

## Quick Start: Local CLI (Zero Dependencies, Node >= 20)

```bash
# Audit a folder of incoming UBL 2.1 / CII XML invoices against your vendor IBAN allowlist:
node src/cli.js \
  --input examples/clean \
  --vendors examples/known-vendors.json \
  --output-dir kreditoren-gate-audit

# Test the RED CEO-fraud IBAN-swap gate (returns exit 1 + CFO_IBAN_FRAUD_ALERT):
node src/cli.js \
  --input examples/fraud/01_iban_swap_ceo_fraud.xml \
  --vendors examples/known-vendors.json \
  --output-dir kreditoren-fraud-audit
```

### Exit Codes

| Exit Code | Meaning |
| --- | --- |
| `0` | All incoming XML invoices passed EN 16931 math, ISO 13616 Mod-97 IBAN, and vendor allowlist checks. |
| `1` | One or more invoices failed EN 16931 validation, XXE block, or triggered **`CFO_IBAN_FRAUD_ALERT`** (silent vendor IBAN swap). |
| `2` | Operational / security error (missing input file, malformed JSON, or `fs.realpathSync` workspace jail violation). |

---

## Vendor IBAN Allowlist Schema (`known-vendors.json`)

```json
{
  "vendors": [
    {
      "vendorName": "Musterbau Präzisionstechnik GmbH",
      "vatId": "DE123456789",
      "allowedIbans": ["DE89370400440532013000"]
    }
  ]
}
```

- Vendors are matched by normalized `vatId` (`BT-31`) or `vendorName` (`BT-27`).
- If a known vendor's incoming invoice specifies ANY IBAN outside `allowedIbans`, the firewall emits `CFO_IBAN_FRAUD_ALERT` and blocks the batch (`exit 1`).
- Set `fail-on-unknown-vendor: "true"` to also block invoices from newly onboarded vendors not yet registered in `known-vendors.json`.

---

## Action Inputs & Outputs

### Inputs

| Input | Required | Default | Description |
| --- | --- | --- | --- |
| `input-path` | Yes | — | Single XML invoice or directory of incoming UBL/CII XML files inside workspace. |
| `vendors-file` | No | `""` | Optional `known-vendors.json` IBAN allowlist inside workspace. |
| `output-dir` | No | `kreditoren-gate-audit` | Directory inside workspace for JSON audit ledger, DATEV CSV, and Markdown summary. |
| `fail-on-error` | No | `"true"` | Exit `1` on EN 16931 errors, XXE attempts, or `CFO_IBAN_FRAUD_ALERT`. |
| `fail-on-unknown-vendor` | No | `"false"` | Exit `1` when an incoming invoice comes from a vendor absent from `vendors-file`. |
| `write-summary` | No | `"true"` | Append Markdown summary & SHA-256 ledger digest to `$GITHUB_STEP_SUMMARY`. |

### Outputs

- `status` (`PASS` / `FAIL`) · `files-checked` · `passed-count` · `failed-count` · `fraud-alerts-count` · `ledger-sha256` (64-hex) · `json-ledger-path` · `datev-csv-path`

---

## Need Managed KoSIT v1.6.3, DATEV EXTF, GoBD Ed25519 Sealing or ERP Automation?

| Product | What It Adds on Top of This Free CLI/Action | Pricing (§ 19 UStG, final price) | Link |
| --- | --- | --- | --- |
| **Kreditoren-Gate Managed Firewall** | Dedicated `.eml` / XML / ZUGFeRD-PDF inbox API, live **KoSIT Validator `v1.6.3`** (XRechnung `3.0.2`), duplicate ledger, Ed25519 GoBD sealing & DATEV EXTF export (`1–50` Mandanten) | **79 €/Mo** (GmbH) · **249 €/Mo** (Kanzlei) | [liebreichsoftware.com/de/kreditoren-gate/](https://liebreichsoftware.com/de/kreditoren-gate/) |
| **ZUGFeRD-Brücke v1.0.0 (Offline Desktop/ERP Bridge)** | Local Windows/Linux batch generator converting ERP CSV/PDF into KoSIT-verified ZUGFeRD 2.3 / XRechnung 3.0.2 (`0` Cloud upload) | **290 €** (Einzelplatz) · **790 €** (Kanzlei/ERP) | [liebreichsoftware.com/de/zugferd-bruecke/](https://liebreichsoftware.com/de/zugferd-bruecke/) |
| **25er-Batch KoSIT v1.6.3 + Auto-Repair** | RAM-only online KoSIT v1.6.3 validation + deterministic Auto-Repair for up to 25 invoices with Ed25519 proof (100% credited toward 48h fix) | **19 €** one-time | [25er-Batch Checkout](https://liebreichsoftware.com/tools/de/audit-beauftragen/?paket=erechnung-batch25-19) |
| **48h ERP E-Rechnung Export Fix Pack** | Hands-on technical fix of your ERP XML/ZUGFeRD export until `0` KoSIT errors | **390 €** one-time | [liebreichsoftware.com/de/e-rechnung-48h-fix/](https://liebreichsoftware.com/de/e-rechnung-48h-fix/) |
| **EU Compliance-as-Code 2027 Starter Template** | Copy-paste GitHub template combining all 9 zero-egress EU 2027 Actions (XRechnung, Kreditoren-Gate, CBAM, Pay Transparency, Battery Passport, CRA Art. 14, NIS2 § 32 BSIG, BFSG WCAG 2.2 AA, SBOM) | **Free (Apache-2.0)** | [eu-compliance-as-code-2027-starter](https://github.com/Liebreich-Software/eu-compliance-as-code-2027-starter) |

---

## License

Licensed under the [Apache License, Version 2.0](LICENSE) (`Apache-2.0`).
© 2026 Liebreich Software · [liebreichsoftware.com](https://liebreichsoftware.com/) · [Zero-Egress Trust Center](https://liebreichsoftware.com/trust/)
