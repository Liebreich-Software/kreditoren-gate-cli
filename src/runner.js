"use strict";

const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const engine = require("./kreditoren-engine.js");

function parseBool(val, defaultValue) {
  if (val === undefined || val === null || String(val).trim() === "") return defaultValue;
  const s = String(val).trim().toLowerCase();
  if (["true", "1", "yes", "on"].includes(s)) return true;
  if (["false", "0", "no", "off"].includes(s)) return false;
  return defaultValue;
}

function resolveInsideJail(targetPath, jailRoot, mustExist) {
  if (!targetPath || typeof targetPath !== "string") throw new Error("Path must be a non-empty string.");
  const realJail = fs.realpathSync(path.resolve(jailRoot));
  const candidate = path.isAbsolute(targetPath) ? path.resolve(targetPath) : path.resolve(realJail, targetPath);
  if (mustExist) {
    if (!fs.existsSync(candidate)) throw new Error(`Path not found: ${targetPath}`);
    const realTarget = fs.realpathSync(candidate);
    const rel = path.relative(realJail, realTarget);
    if (rel.startsWith("..") || path.isAbsolute(rel)) {
      throw new Error(`Workspace jail violation: '${targetPath}' resolves outside workspace root.`);
    }
    return realTarget;
  }
  let probe = candidate;
  const tail = [];
  while (!fs.existsSync(probe)) {
    const parent = path.dirname(probe);
    if (parent === probe) break;
    tail.unshift(path.basename(probe));
    probe = parent;
  }
  const fullNormalized = path.resolve(fs.realpathSync(probe), ...tail);
  const rel = path.relative(realJail, fullNormalized);
  if (rel.startsWith("..") || path.isAbsolute(rel)) {
    throw new Error(`Workspace jail violation: output path '${targetPath}' escapes workspace root.`);
  }
  return fullNormalized;
}

function collectXmlFiles(safeTarget, jailRoot) {
  const st = fs.statSync(safeTarget);
  if (st.isFile()) return [safeTarget];
  const out = [];
  const entries = fs.readdirSync(safeTarget).sort();
  for (const name of entries) {
    const full = path.join(safeTarget, name);
    const realFull = resolveInsideJail(full, jailRoot, true);
    if (fs.statSync(realFull).isFile() && name.toLowerCase().endsWith(".xml")) {
      out.push(realFull);
    }
  }
  return out;
}

function escMd(s) {
  return String(s ?? "").replace(/\|/g, "\\|").replace(/\r?\n/g, " ");
}

function buildMarkdownSummary(summary, results) {
  const lines = [];
  lines.push("## Kreditoren-Gate — Incoming E-Rechnung 2027 & IBAN-Swap Fraud Audit");
  lines.push("");
  if (summary.fraudAlertsCount > 0) {
    lines.push(`> **CFO_IBAN_FRAUD_ALERT:** **${summary.fraudAlertsCount}** incoming invoice(s) triggered an UNTRUSTED IBAN swap alert! **STOP PAYMENT & VERIFY OUT-OF-BAND!**`);
  } else if (summary.failedCount > 0) {
    lines.push(`> **INCOMING INVOICE REJECTED:** **${summary.failedCount} of ${summary.filesChecked}** invoice(s) failed EN 16931 / IBAN validation.`);
  } else {
    lines.push(`> **ALL ${summary.filesChecked} INCOMING INVOICE(S) ACCEPTED:** EN 16931 core math, ISO 13616 Mod-97 IBAN, and vendor allowlist verified (Ledger SHA-256: \`${summary.ledgerSha256.slice(0, 16)}...\`).`);
  }
  lines.push("");
  lines.push("| File | Syntax | Invoice # | Vendor | Gross | IBAN Fraud Check | Status |");
  lines.push("|---|---|---|---|---:|---|---|");
  for (const r of results) {
    const p = r.parsed || {};
    const gross = p.grossEur !== null && p.grossEur !== undefined ? `${p.grossEur.toFixed(2)} ${p.bt5Currency || ""}` : "—";
    lines.push(
      `| \`${escMd(r.filename)}\` | ${escMd(r.syntax)} | \`${escMd(p.bt1InvoiceNumber || "—")}\` | ${escMd(p.bt27SellerName || "—")} | ${gross} | **${escMd(r.ibanTrustStatus)}** | **${r.status}** |`
    );
  }
  lines.push("");
  lines.push("_100 % lokal im Runner (Zero-Egress) · Keine Rechnungsdaten verlassen Ihren Host · Technische Prüfung, keine Steuer-/Rechtsberatung (§ 2 RDG / StBerG). Live Managed Kreditoren-Gate (KoSIT v1.6.3 + DATEV EXTF, 79/249 €/Mo) & ZUGFeRD-Brücke (290/790 €): [liebreichsoftware.com/de/kreditoren-gate/](https://liebreichsoftware.com/de/kreditoren-gate/) · [liebreichsoftware.com/de/zugferd-bruecke/](https://liebreichsoftware.com/de/zugferd-bruecke/)_");
  return lines.join("\n") + "\n";
}

function writeGithubOutput(outputFile, kv) {
  if (!outputFile) return;
  const lines = Object.entries(kv).map(([k, v]) => `${k}=${String(v ?? "").replace(/\r?\n/g, " ")}`);
  fs.appendFileSync(outputFile, lines.join("\n") + "\n", "utf8");
}

function runKreditorenGate(options) {
  const jailRoot = options.workspaceRoot || process.env.GITHUB_WORKSPACE || process.cwd();
  const outputDirRaw = options.outputDir || "kreditoren-gate-audit";
  const failOnError = parseBool(options.failOnError, true);
  const failOnUnknownVendor = parseBool(options.failOnUnknownVendor, false);
  const writeSummary = parseBool(options.writeSummary, true);
  const githubOutputPath = options.githubOutputPath || process.env.GITHUB_OUTPUT || "";
  const githubSummaryPath = options.githubSummaryPath || process.env.GITHUB_STEP_SUMMARY || "";

  let xmlFiles = [];
  let knownVendors = options.knownVendors || [];
  let safeOutputDir;
  try {
    const safeInput = resolveInsideJail(options.inputPath, jailRoot, true);
    xmlFiles = collectXmlFiles(safeInput, jailRoot);
    if (options.vendorsFile && String(options.vendorsFile).trim()) {
      const safeVendors = resolveInsideJail(options.vendorsFile, jailRoot, true);
      const parsedVendors = JSON.parse(fs.readFileSync(safeVendors, "utf8"));
      knownVendors = Array.isArray(parsedVendors) ? parsedVendors : (parsedVendors.vendors || []);
    }
    safeOutputDir = resolveInsideJail(outputDirRaw, jailRoot, false);
  } catch (err) {
    return { exitCode: 2, error: err.message };
  }

  if (xmlFiles.length === 0) {
    return { exitCode: 2, error: `No .xml invoice files found at: ${options.inputPath}` };
  }

  const results = xmlFiles.map((f) => {
    const rawXml = fs.readFileSync(f, "utf8");
    return engine.auditInvoiceXml(rawXml, path.basename(f), { knownVendors, failOnUnknownVendor });
  });

  const passedCount = results.filter((r) => r.status === "PASS").length;
  const failedCount = results.length - passedCount;
  const fraudAlertsCount = results.filter((r) => r.fraudAlert).length;
  const status = failedCount === 0 ? "PASS" : "FAIL";

  const ledgerBody = {
    schema: "liebreich-kreditoren-gate-ledger/v1",
    zeroEgress: true,
    status,
    filesChecked: results.length,
    passedCount,
    failedCount,
    fraudAlertsCount,
    results,
  };
  const ledgerSha256 = crypto.createHash("sha256").update(JSON.stringify(ledgerBody), "utf8").digest("hex");
  const summary = {
    status,
    filesChecked: results.length,
    passedCount,
    failedCount,
    fraudAlertsCount,
    ledgerSha256,
  };

  fs.mkdirSync(safeOutputDir, { recursive: true });
  const jsonPath = path.join(safeOutputDir, "kreditoren-audit-ledger.json");
  const csvPath = path.join(safeOutputDir, "kreditoren-datev-export.csv");
  const mdPath = path.join(safeOutputDir, "kreditoren-summary.md");

  const csvContent = engine.exportDatevSafeCsv(results);
  const mdContent = buildMarkdownSummary(summary, results);
  fs.writeFileSync(jsonPath, JSON.stringify({ ...ledgerBody, ledgerSha256 }, null, 2) + "\n", "utf8");
  fs.writeFileSync(csvPath, csvContent, "utf8");
  fs.writeFileSync(mdPath, mdContent, "utf8");

  const outputs = {
    status,
    "files-checked": String(results.length),
    "passed-count": String(passedCount),
    "failed-count": String(failedCount),
    "fraud-alerts-count": String(fraudAlertsCount),
    "ledger-sha256": ledgerSha256,
    "json-ledger-path": jsonPath,
    "datev-csv-path": csvPath,
  };

  writeGithubOutput(githubOutputPath, outputs);
  if (writeSummary && githubSummaryPath) {
    fs.appendFileSync(githubSummaryPath, mdContent, "utf8");
  }

  return {
    exitCode: failOnError && failedCount > 0 ? 1 : 0,
    summary,
    results,
    outputs,
    jsonPath,
    csvPath,
    mdPath,
    markdown: mdContent,
  };
}

module.exports = {
  parseBool,
  resolveInsideJail,
  buildMarkdownSummary,
  runKreditorenGate,
};
