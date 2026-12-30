"use strict";

const { runKreditorenGate } = require("./runner.js");

function getInput(name, fallback = "") {
  const k1 = "INPUT_" + name.replace(/ /g, "_").toUpperCase();
  const k2 = "INPUT_" + name.replace(/[- ]/g, "_").toUpperCase();
  if (process.env[k1] !== undefined && process.env[k1] !== "") return process.env[k1].trim();
  if (process.env[k2] !== undefined && process.env[k2] !== "") return process.env[k2].trim();
  return fallback;
}

function main() {
  const outcome = runKreditorenGate({
    inputPath: getInput("input-path"),
    vendorsFile: getInput("vendors-file", ""),
    outputDir: getInput("output-dir", "kreditoren-gate-audit"),
    failOnError: getInput("fail-on-error", "true"),
    failOnUnknownVendor: getInput("fail-on-unknown-vendor", "false"),
    writeSummary: getInput("write-summary", "true"),
  });

  if (outcome.error) {
    console.error(`::error::${outcome.error}`);
    process.exit(outcome.exitCode || 2);
  }

  const s = outcome.summary;
  console.log(
    `Kreditoren-Gate Audit: status=${s.status}, checked=${s.filesChecked}, passed=${s.passedCount}, ` +
      `failed=${s.failedCount}, fraud_alerts=${s.fraudAlertsCount}, sha256=${s.ledgerSha256}`
  );
  if (outcome.exitCode !== 0) {
    for (const r of outcome.results.filter((x) => x.status !== "PASS")) {
      console.error(`::error file=${r.filename}::${(r.errors || []).join(" | ")}`);
    }
    process.exit(outcome.exitCode);
  }
}

main();
