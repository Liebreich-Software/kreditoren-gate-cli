import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const engine = require("../src/kreditoren-engine.js");
const runner = require("../src/runner.js");

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");

const CLEAN_UBL = fs.readFileSync(path.join(REPO_ROOT, "examples/clean/01_clean_ubl_invoice.xml"), "utf8");
const CLEAN_CII = fs.readFileSync(path.join(REPO_ROOT, "examples/clean/02_clean_cii_invoice.xml"), "utf8");
const FRAUD_UBL = fs.readFileSync(path.join(REPO_ROOT, "examples/fraud/01_iban_swap_ceo_fraud.xml"), "utf8");
const KNOWN_VENDORS = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, "examples/known-vendors.json"), "utf8")).vendors;

test("1. Clean UBL 2.1 incoming invoice passes EN 16931, ISO 13616 Mod-97 IBAN, and vendor allowlist", () => {
  const res = engine.auditInvoiceXml(CLEAN_UBL, "01_clean_ubl_invoice.xml", { knownVendors: KNOWN_VENDORS });
  assert.equal(res.status, "PASS");
  assert.equal(res.syntax, "UBL_2_1");
  assert.equal(res.fraudAlert, false);
  assert.equal(res.ibanTrustStatus, "ALLOWLIST_VERIFIED");
  assert.equal(res.parsed.bt1InvoiceNumber, "RE-2027-00104");
  assert.equal(res.parsed.bt84PayeeIban, "DE89370400440532013000");
  assert.equal(res.parsed.netEur, 1200);
  assert.equal(res.parsed.taxEur, 228);
  assert.equal(res.parsed.grossEur, 1428);
  assert.equal(res.errors.length, 0);
});

test("2. Clean CII D16B incoming invoice passes multi-line integer-cent math and vendor allowlist", () => {
  const res = engine.auditInvoiceXml(CLEAN_CII, "02_clean_cii_invoice.xml", { knownVendors: KNOWN_VENDORS });
  assert.equal(res.status, "PASS");
  assert.equal(res.syntax, "CII_D16B");
  assert.equal(res.fraudAlert, false);
  assert.equal(res.ibanTrustStatus, "ALLOWLIST_VERIFIED");
  assert.equal(res.parsed.bt1InvoiceNumber, "CII-2027-0042");
  assert.equal(res.parsed.bt2IssueDate, "2027-01-05");
  assert.equal(res.parsed.lineCount, 2);
  assert.equal(res.parsed.netEur, 800);
  assert.equal(res.parsed.taxEur, 152);
  assert.equal(res.parsed.grossEur, 952);
});

test("3. RED: Silent vendor IBAN swap triggers CFO_IBAN_FRAUD_ALERT and fails gate", () => {
  const res = engine.auditInvoiceXml(FRAUD_UBL, "01_iban_swap_ceo_fraud.xml", { knownVendors: KNOWN_VENDORS });
  assert.equal(res.status, "FAIL");
  assert.equal(res.fraudAlert, true);
  assert.equal(res.ibanTrustStatus, "CFO_IBAN_FRAUD_ALERT");
  assert.ok(res.errors.some((e) => e.includes("CFO_IBAN_FRAUD_ALERT") && e.includes("UNTRUSTED IBAN")));
});

test("4. RED: Invalid ISO 13616 Mod-97 check digit is rejected", () => {
  const badIbanXml = CLEAN_UBL.replace("DE89370400440532013000", "DE89370400440532013001");
  const res = engine.auditInvoiceXml(badIbanXml, "bad_iban.xml", { knownVendors: [] });
  assert.equal(res.status, "FAIL");
  assert.ok(res.errors.some((e) => e.includes("ISO13616-BT-84") && e.includes("Mod-97")));
});

test("5. RED: Invalid German USt-IdNr (BT-31) is rejected", () => {
  const badVatXml = CLEAN_UBL.replace("DE123456789", "DE12345");
  const res = engine.auditInvoiceXml(badVatXml, "bad_vat.xml", { knownVendors: [] });
  assert.equal(res.status, "FAIL");
  assert.ok(res.errors.some((e) => e.includes("EN16931-BT-31")));
});

test("6. RED: Exact 1-cent integer arithmetic catches BR-CO-10 line-sum & BR-CO-15 gross tampering", () => {
  const badLineSum = CLEAN_UBL.replace(
    '<cbc:LineExtensionAmount currencyID="EUR">1200.00</cbc:LineExtensionAmount>\n  </cac:InvoiceLine>',
    '<cbc:LineExtensionAmount currencyID="EUR">1199.99</cbc:LineExtensionAmount>\n  </cac:InvoiceLine>'
  );
  const res1 = engine.auditInvoiceXml(badLineSum, "bad_line_sum.xml", { knownVendors: KNOWN_VENDORS });
  assert.equal(res1.status, "FAIL");
  assert.ok(res1.errors.some((e) => e.includes("BR-CO-10")));

  const badGross = CLEAN_UBL.replace(
    '<cbc:TaxInclusiveAmount currencyID="EUR">1428.00</cbc:TaxInclusiveAmount>',
    '<cbc:TaxInclusiveAmount currencyID="EUR">1428.01</cbc:TaxInclusiveAmount>'
  );
  const res2 = engine.auditInvoiceXml(badGross, "bad_gross.xml", { knownVendors: KNOWN_VENDORS });
  assert.equal(res2.status, "FAIL");
  assert.ok(res2.errors.some((e) => e.includes("BR-CO-15")));
});

test("7. RED: XXE DOCTYPE / ENTITY declaration is blocked fail-closed", () => {
  const xxeXml = `<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>${CLEAN_UBL.replace(/^<\?xml[^?]+\?>/, "")}`;
  const res = engine.auditInvoiceXml(xxeXml, "xxe.xml", { knownVendors: KNOWN_VENDORS });
  assert.equal(res.status, "FAIL");
  assert.equal(res.syntax, "INVALID");
  assert.ok(res.errors.some((e) => e.includes("SECURITY_BLOCK") && e.includes("XXE")));
});

test("8. RED: CWE-1236 CSV formula injection payloads are neutralized in DATEV export", () => {
  const evilXml = CLEAN_UBL
    .replaceAll("Musterbau Präzisionstechnik GmbH", '=HYPERLINK("http://evil.invalid","Click")')
    .replace("RE-2027-00104", "+cmd|'/C calc'!A0");
  const res = engine.auditInvoiceXml(evilXml, "evil.xml", { knownVendors: [] });
  const csv = engine.exportDatevSafeCsv([res]);
  assert.ok(csv.includes("'+cmd|"), "Leading + formula must be prefixed with apostrophe");
  assert.ok(csv.includes("'=HYPERLINK("), "Leading = formula must be prefixed with apostrophe");
  assert.ok(csv.includes("1200,00;228,00;1428,00;1428,00"), "DATEV German decimal comma formatting required");
});

test("9. RED: Unknown vendor warns by default and fails when failOnUnknownVendor=true", () => {
  const unknownXml = CLEAN_UBL
    .replaceAll("Musterbau Präzisionstechnik GmbH", "Unbekannter Lieferant AG")
    .replace("DE123456789", "DE555666777");
  const soft = engine.auditInvoiceXml(unknownXml, "unknown.xml", { knownVendors: KNOWN_VENDORS, failOnUnknownVendor: false });
  assert.equal(soft.status, "PASS");
  assert.equal(soft.ibanTrustStatus, "UNKNOWN_VENDOR_REVIEW");
  assert.equal(soft.warnings.length, 1);

  const strict = engine.auditInvoiceXml(unknownXml, "unknown.xml", { knownVendors: KNOWN_VENDORS, failOnUnknownVendor: true });
  assert.equal(strict.status, "FAIL");
  assert.equal(strict.ibanTrustStatus, "UNKNOWN_VENDOR_REVIEW");
});

test("10. Runner E2E: clean directory passes (exit 0) and fraud invoice fails (exit 1) with SHA-256 ledger + DATEV CSV", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "kg-test-"));
  try {
    fs.cpSync(path.join(REPO_ROOT, "examples"), path.join(tmp, "examples"), { recursive: true });
    const ghOut = path.join(tmp, "gh_out.txt");
    const ghSum = path.join(tmp, "gh_sum.md");

    const passRun = runner.runKreditorenGate({
      workspaceRoot: tmp,
      inputPath: "examples/clean",
      vendorsFile: "examples/known-vendors.json",
      outputDir: "out-clean",
      githubOutputPath: ghOut,
      githubSummaryPath: ghSum,
    });
    assert.equal(passRun.exitCode, 0);
    assert.equal(passRun.summary.status, "PASS");
    assert.equal(passRun.summary.filesChecked, 2);
    assert.equal(passRun.summary.passedCount, 2);
    assert.equal(passRun.summary.fraudAlertsCount, 0);
    assert.match(passRun.summary.ledgerSha256, /^[0-9a-f]{64}$/);
    assert.ok(fs.existsSync(passRun.jsonPath));
    assert.ok(fs.existsSync(passRun.csvPath));
    assert.ok(fs.readFileSync(ghOut, "utf8").includes("status=PASS"));
    assert.ok(fs.readFileSync(ghSum, "utf8").includes("ALL 2 INCOMING INVOICE(S) ACCEPTED"));

    const fraudRun = runner.runKreditorenGate({
      workspaceRoot: tmp,
      inputPath: "examples/fraud/01_iban_swap_ceo_fraud.xml",
      vendorsFile: "examples/known-vendors.json",
      outputDir: "out-fraud",
    });
    assert.equal(fraudRun.exitCode, 1);
    assert.equal(fraudRun.summary.status, "FAIL");
    assert.equal(fraudRun.summary.fraudAlertsCount, 1);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("11. RED: fs.realpathSync workspace jail rejects path traversal and escaping symlinks (exit 2)", () => {
  const ws = fs.mkdtempSync(path.join(os.tmpdir(), "kg-ws-"));
  const outside = fs.mkdtempSync(path.join(os.tmpdir(), "kg-out-"));
  try {
    const outsideXml = path.join(outside, "escape.xml");
    fs.writeFileSync(outsideXml, CLEAN_UBL, "utf8");
    fs.symlinkSync(outsideXml, path.join(ws, "evil_link.xml"));

    const r1 = runner.runKreditorenGate({
      workspaceRoot: ws,
      inputPath: "../" + path.basename(outside) + "/escape.xml",
      outputDir: "out",
    });
    assert.equal(r1.exitCode, 2);
    assert.match(r1.error, /Workspace jail violation/);

    const r2 = runner.runKreditorenGate({
      workspaceRoot: ws,
      inputPath: "evil_link.xml",
      outputDir: "out",
    });
    assert.equal(r2.exitCode, 2);
    assert.match(r2.error, /Workspace jail violation/);

    const r3 = runner.runKreditorenGate({
      workspaceRoot: ws,
      inputPath: path.join(ws, "evil_link.xml"),
      outputDir: "../escape-dir",
    });
    assert.equal(r3.exitCode, 2);
  } finally {
    fs.rmSync(ws, { recursive: true, force: true });
    fs.rmSync(outside, { recursive: true, force: true });
  }
});

test("12. CLI binary E2E: clean fixtures exit 0, CEO-fraud IBAN swap exits 1", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "kg-cli-"));
  try {
    fs.cpSync(path.join(REPO_ROOT, "examples"), path.join(tmp, "examples"), { recursive: true });
    const cli = path.join(REPO_ROOT, "src/cli.js");

    const ok = spawnSync(process.execPath, [cli, "--input", "examples/clean", "--vendors", "examples/known-vendors.json", "--output-dir", "audit-ok", "--workspace", tmp], {
      cwd: tmp,
      encoding: "utf8",
    });
    assert.equal(ok.status, 0, ok.stderr);
    assert.ok(ok.stdout.includes("ALL 2 INCOMING INVOICE(S) ACCEPTED"));

    const fail = spawnSync(process.execPath, [cli, "--input", "examples/fraud/01_iban_swap_ceo_fraud.xml", "--vendors", "examples/known-vendors.json", "--output-dir", "audit-fail", "--workspace", tmp], {
      cwd: tmp,
      encoding: "utf8",
    });
    assert.equal(fail.status, 1, fail.stderr);
    assert.ok(fail.stdout.includes("CFO_IBAN_FRAUD_ALERT"));
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("13. Zero-egress static audit: src/ contains zero network or subprocess primitives", () => {
  const srcDir = path.join(REPO_ROOT, "src");
  const forbidden = /\b(require\s*\(\s*["'](?:node:)?(?:http|https|net|tls|dgram|dns|child_process)["']\s*\)|fetch\s*\(|XMLHttpRequest|WebSocket)\b/;
  for (const file of fs.readdirSync(srcDir).filter((f) => f.endsWith(".js"))) {
    const content = fs.readFileSync(path.join(srcDir, file), "utf8");
    assert.equal(forbidden.test(content), false, `Forbidden network/subprocess call found in src/${file}`);
  }
});
