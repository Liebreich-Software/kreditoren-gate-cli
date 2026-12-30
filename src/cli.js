#!/usr/bin/env node
"use strict";

const { runKreditorenGate } = require("./runner.js");

function parseArgs(argv) {
  const args = {
    inputPath: "",
    vendorsFile: "",
    outputDir: "kreditoren-gate-audit",
    failOnError: "true",
    failOnUnknownVendor: "false",
    workspaceRoot: process.cwd(),
    help: false,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === "--help" || a === "-h") args.help = true;
    else if (a === "--input" || a === "-i") args.inputPath = argv[++i] || "";
    else if (a === "--vendors" || a === "-v") args.vendorsFile = argv[++i] || "";
    else if (a === "--output-dir" || a === "-o") args.outputDir = argv[++i] || "kreditoren-gate-audit";
    else if (a === "--fail-on-error") args.failOnError = argv[++i] || "true";
    else if (a === "--no-fail") args.failOnError = "false";
    else if (a === "--fail-on-unknown-vendor") args.failOnUnknownVendor = argv[++i] || "true";
    else if (a === "--workspace") args.workspaceRoot = argv[++i] || process.cwd();
    else if (!a.startsWith("-") && !args.inputPath) args.inputPath = a;
  }
  return args;
}

function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.help || !args.inputPath) {
    console.log(
      [
        "kreditoren-gate — Zero-Egress German 2027 Incoming E-Rechnung & IBAN Fraud Firewall CLI",
        "",
        "Usage:",
        "  kreditoren-gate --input <invoice.xml|dir> [--vendors known-vendors.json] [--output-dir <dir>] [--fail-on-error true|false]",
        "",
        "Exit codes: 0 = PASS, 1 = EN 16931 error or CFO_IBAN_FRAUD_ALERT, 2 = missing file / jail / JSON error.",
      ].join("\n")
    );
    process.exit(args.help ? 0 : 2);
  }

  const outcome = runKreditorenGate({
    inputPath: args.inputPath,
    vendorsFile: args.vendorsFile,
    outputDir: args.outputDir,
    failOnError: args.failOnError,
    failOnUnknownVendor: args.failOnUnknownVendor,
    writeSummary: false,
    workspaceRoot: args.workspaceRoot,
  });

  if (outcome.error) {
    console.error(`ERROR: ${outcome.error}`);
    process.exit(outcome.exitCode || 2);
  }

  process.stdout.write(outcome.markdown);
  process.exit(outcome.exitCode);
}

main();
