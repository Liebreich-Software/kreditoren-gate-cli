"use strict";

const crypto = require("node:crypto");

const MAX_XML_BYTES = 2 * 1024 * 1024; // 2 MiB hard guard

const IBAN_LENGTHS = {
  AT: 20, BE: 16, BG: 22, CH: 21, CY: 28, CZ: 24, DE: 22, DK: 18,
  EE: 20, ES: 24, FI: 18, FR: 27, GB: 22, GR: 27, HR: 21, HU: 28,
  IE: 22, IS: 26, IT: 27, LI: 21, LT: 20, LU: 20, LV: 21, MT: 31,
  NL: 18, NO: 15, PL: 28, PT: 25, RO: 24, SE: 24, SI: 19, SK: 24,
};

function decodeXmlEntities(s) {
  return String(s || "")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&amp;/g, "&")
    .trim();
}

function normalizeIban(raw) {
  return String(raw || "").replace(/\s+/g, "").toUpperCase();
}

function validateIban(raw) {
  const iban = normalizeIban(raw);
  if (!iban) return { ok: false, iban: "", reason: "Payee IBAN (BT-84) is missing." };
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(iban)) {
    return { ok: false, iban, reason: `IBAN '${iban}' has invalid ISO 13616 structure.` };
  }
  const cc = iban.slice(0, 2);
  const expectedLen = IBAN_LENGTHS[cc];
  if (expectedLen && iban.length !== expectedLen) {
    return { ok: false, iban, reason: `IBAN '${iban}' length ${iban.length} != expected ${expectedLen} for ${cc}.` };
  }
  const rearranged = iban.slice(4) + iban.slice(0, 4);
  let digits = "";
  for (let i = 0; i < rearranged.length; i += 1) {
    const code = rearranged.charCodeAt(i);
    if (code >= 48 && code <= 57) digits += rearranged[i];
    else if (code >= 65 && code <= 90) digits += String(code - 55);
    else return { ok: false, iban, reason: `Invalid character in IBAN '${iban}'.` };
  }
  if (BigInt(digits) % 97n !== 1n) {
    return { ok: false, iban, reason: `IBAN '${iban}' failed ISO 13616 Mod-97 check digit.` };
  }
  return { ok: true, iban, reason: "Valid ISO 13616 Mod-97 IBAN." };
}

function validateVatId(raw) {
  const vat = String(raw || "").replace(/\s+/g, "").toUpperCase();
  if (!vat) return { ok: false, vat: "", reason: "Seller VAT ID / USt-IdNr (BT-31) is missing." };
  if (vat.startsWith("DE")) {
    if (!/^DE\d{9}$/.test(vat)) {
      return { ok: false, vat, reason: `German USt-IdNr '${vat}' must match DE + 9 digits.` };
    }
    return { ok: true, vat, reason: "Valid DE USt-IdNr format." };
  }
  if (!/^[A-Z]{2}[A-Z0-9]{2,14}$/.test(vat)) {
    return { ok: false, vat, reason: `EU VAT ID '${vat}' has invalid format.` };
  }
  return { ok: true, vat, reason: "Valid EU VAT ID format." };
}

function parseCents(raw) {
  if (raw === null || raw === undefined) return null;
  const s = String(raw).trim();
  if (!/^-?\d+(?:\.\d{1,4})?$/.test(s)) return null;
  const neg = s.startsWith("-");
  const clean = neg ? s.slice(1) : s;
  const [whole, frac = ""] = clean.split(".");
  const padded = (frac + "00").slice(0, 2);
  const cents = parseInt(whole, 10) * 100 + parseInt(padded, 10);
  // Check exact rounding if >2 fractional digits
  if (frac.length > 2 && parseInt(frac.slice(2, 3), 10) >= 5) {
    return neg ? -(cents + 1) : cents + 1;
  }
  return neg ? -cents : cents;
}

function extractFirstBlock(xml, localTag) {
  const re = new RegExp(`<(?:[A-Za-z0-9_-]+:)?${localTag}(?:\\s[^>]*)?>([\\s\\S]*?)</(?:[A-Za-z0-9_-]+:)?${localTag}>`, "i");
  const m = xml.match(re);
  return m ? m[1] : "";
}

function extractAllBlocks(xml, localTag) {
  const re = new RegExp(`<(?:[A-Za-z0-9_-]+:)?${localTag}(?:\\s[^>]*)?>([\\s\\S]*?)</(?:[A-Za-z0-9_-]+:)?${localTag}>`, "gi");
  const out = [];
  let m;
  while ((m = re.exec(xml)) !== null) out.push(m[1]);
  return out;
}

function extractFirstText(xml, localTag) {
  const blk = extractFirstBlock(xml, localTag);
  return blk ? decodeXmlEntities(blk.replace(/<[^>]+>/g, "")) : "";
}

function normalizeDate(raw) {
  const s = String(raw || "").trim();
  if (/^\d{4}-\d{2}-\d{2}$/.test(s)) return s;
  if (/^\d{8}$/.test(s)) return `${s.slice(0, 4)}-${s.slice(4, 6)}-${s.slice(6, 8)}`;
  return "";
}

function parseInvoiceXml(rawXml) {
  if (typeof rawXml !== "string" || !rawXml.trim()) {
    throw new Error("Invoice XML is empty.");
  }
  if (Buffer.byteLength(rawXml, "utf8") > MAX_XML_BYTES) {
    throw new Error(`Invoice XML exceeds ${MAX_XML_BYTES} byte safety guard.`);
  }
  if (/<!\s*(DOCTYPE|ENTITY)\b/i.test(rawXml)) {
    throw new Error("SECURITY_BLOCK: XML DOCTYPE / ENTITY declarations are forbidden (XXE protection).");
  }
  const xml = rawXml.replace(/<!--[\s\S]*?-->/g, "");

  if (/<(?:[A-Za-z0-9_-]+:)?CrossIndustryInvoice\b/i.test(xml)) {
    const exDoc = extractFirstBlock(xml, "ExchangedDocument");
    const tx = extractFirstBlock(xml, "SupplyChainTradeTransaction");
    const agreement = extractFirstBlock(tx, "ApplicableHeaderTradeAgreement");
    const settlement = extractFirstBlock(tx, "ApplicableHeaderTradeSettlement");
    const seller = extractFirstBlock(agreement, "SellerTradeParty");
    const monetary = extractFirstBlock(settlement, "SpecifiedTradeSettlementHeaderMonetarySummation");
    const paymentMeans = extractFirstBlock(settlement, "SpecifiedTradeSettlementPaymentMeans");
    const payeeAcc = extractFirstBlock(paymentMeans, "PayeePartyCreditorFinancialAccount");

    const vatMatch = seller.match(/<(?:[A-Za-z0-9_-]+:)?ID[^>]*schemeID=["']VA["'][^>]*>([^<]+)</i);
    const lineBlocks = extractAllBlocks(tx, "IncludedSupplyChainTradeLineItem");
    const lineNetCents = lineBlocks.map((lb) => {
      const ls = extractFirstBlock(lb, "SpecifiedLineTradeSettlement");
      const lm = extractFirstBlock(ls, "SpecifiedTradeSettlementLineMonetarySummation");
      return parseCents(extractFirstText(lm, "LineTotalAmount"));
    }).filter((v) => v !== null);

    return {
      syntax: "CII_D16B",
      bt1InvoiceNumber: extractFirstText(exDoc, "ID"),
      bt2IssueDate: normalizeDate(extractFirstText(extractFirstBlock(exDoc, "IssueDateTime"), "DateTimeString")),
      bt5Currency: extractFirstText(settlement, "InvoiceCurrencyCode").toUpperCase(),
      bt10BuyerReference: extractFirstText(agreement, "BuyerReference"),
      bt27SellerName: extractFirstText(seller, "Name"),
      bt31SellerVatId: vatMatch ? decodeXmlEntities(vatMatch[1]) : "",
      bt84PayeeIban: extractFirstText(payeeAcc, "IBANID"),
      lineCount: lineBlocks.length,
      computedLineSumCents: lineNetCents.length ? lineNetCents.reduce((a, b) => a + b, 0) : null,
      bt106LineSumCents: parseCents(extractFirstText(monetary, "LineTotalAmount")),
      bt109NetTotalCents: parseCents(extractFirstText(monetary, "TaxBasisTotalAmount")),
      bt110TaxTotalCents: parseCents(extractFirstText(monetary, "TaxTotalAmount")),
      bt112GrossTotalCents: parseCents(extractFirstText(monetary, "GrandTotalAmount")),
      bt115PayableCents: parseCents(extractFirstText(monetary, "DuePayableAmount")),
    };
  }

  if (/<(?:[A-Za-z0-9_-]+:)?Invoice\b/i.test(xml)) {
    // Strip nested blocks to cleanly read root-level BT-1 / BT-2 / BT-5 / BT-10
    const headerSlice = xml.split(/<(?:[A-Za-z0-9_-]+:)?AccountingSupplierParty\b/i)[0] || xml;
    const supplier = extractFirstBlock(xml, "AccountingSupplierParty");
    const supplierParty = extractFirstBlock(supplier, "Party") || supplier;
    const taxScheme = extractFirstBlock(supplierParty, "PartyTaxScheme");
    const legalEntity = extractFirstBlock(supplierParty, "PartyLegalEntity");
    const partyName = extractFirstBlock(supplierParty, "PartyName");
    const paymentMeans = extractFirstBlock(xml, "PaymentMeans");
    const payeeAcc = extractFirstBlock(paymentMeans, "PayeeFinancialAccount");
    const taxTotalBlock = extractFirstBlock(xml, "TaxTotal");
    const monetary = extractFirstBlock(xml, "LegalMonetaryTotal");

    const lineBlocks = extractAllBlocks(xml, "InvoiceLine");
    const lineNetCents = lineBlocks.map((lb) => parseCents(extractFirstText(lb, "LineExtensionAmount"))).filter((v) => v !== null);

    return {
      syntax: "UBL_2_1",
      bt1InvoiceNumber: extractFirstText(headerSlice, "ID"),
      bt2IssueDate: normalizeDate(extractFirstText(headerSlice, "IssueDate")),
      bt5Currency: extractFirstText(headerSlice, "DocumentCurrencyCode").toUpperCase(),
      bt10BuyerReference: extractFirstText(headerSlice, "BuyerReference"),
      bt27SellerName: extractFirstText(legalEntity, "RegistrationName") || extractFirstText(partyName, "Name"),
      bt31SellerVatId: extractFirstText(taxScheme, "CompanyID"),
      bt84PayeeIban: extractFirstText(payeeAcc, "ID"),
      lineCount: lineBlocks.length,
      computedLineSumCents: lineNetCents.length ? lineNetCents.reduce((a, b) => a + b, 0) : null,
      bt106LineSumCents: parseCents(extractFirstText(monetary, "LineExtensionAmount")),
      bt109NetTotalCents: parseCents(extractFirstText(monetary, "TaxExclusiveAmount")),
      bt110TaxTotalCents: parseCents(extractFirstText(taxTotalBlock, "TaxAmount")),
      bt112GrossTotalCents: parseCents(extractFirstText(monetary, "TaxInclusiveAmount")),
      bt115PayableCents: parseCents(extractFirstText(monetary, "PayableAmount")),
    };
  }

  throw new Error("Unsupported XML root element: expected UBL 2.1 <Invoice> or UN/CEFACT CII <CrossIndustryInvoice>.");
}

function normVendorKey(s) {
  return String(s || "").toLowerCase().replace(/[^a-z0-9äöüß]+/g, " ").trim();
}

function evaluateVendorIbanTrust(parsed, knownVendors) {
  if (!Array.isArray(knownVendors) || knownVendors.length === 0) {
    return { status: "NO_ALLOWLIST_CONFIGURED", matchedVendor: null, fraudAlert: false, message: "No known-vendors.json allowlist supplied." };
  }
  const invVat = String(parsed.bt31SellerVatId || "").replace(/\s+/g, "").toUpperCase();
  const invName = normVendorKey(parsed.bt27SellerName);
  const invIban = normalizeIban(parsed.bt84PayeeIban);

  const match = knownVendors.find((v) => {
    const vVat = String(v.vatId || "").replace(/\s+/g, "").toUpperCase();
    const vName = normVendorKey(v.vendorName || v.name || "");
    return (vVat && invVat && vVat === invVat) || (vName && invName && vName === invName);
  });

  if (!match) {
    return {
      status: "UNKNOWN_VENDOR_REVIEW",
      matchedVendor: null,
      fraudAlert: false,
      message: `Vendor '${parsed.bt27SellerName || invVat}' is not in known-vendors.json (new supplier onboarding review).`,
    };
  }

  const allowed = (match.allowedIbans || []).map(normalizeIban).filter(Boolean);
  if (allowed.includes(invIban)) {
    return {
      status: "ALLOWLIST_VERIFIED",
      matchedVendor: match.vendorName || match.name || match.vatId,
      fraudAlert: false,
      message: `IBAN ${invIban} matches verified vendor allowlist for ${match.vendorName || match.vatId}.`,
    };
  }

  return {
    status: "CFO_IBAN_FRAUD_ALERT",
    matchedVendor: match.vendorName || match.name || match.vatId,
    fraudAlert: true,
    expectedIbans: allowed,
    receivedIban: invIban,
    message: `CFO_IBAN_FRAUD_ALERT: Vendor '${match.vendorName || match.vatId}' invoice directs payment to UNTRUSTED IBAN '${invIban}' (allowlist expects: ${allowed.join(", ")}). STOP PAYMENT & VERIFY OUT-OF-BAND!`,
  };
}

function auditInvoiceXml(rawXml, filename, options = {}) {
  const knownVendors = options.knownVendors || [];
  const failOnUnknownVendor = Boolean(options.failOnUnknownVendor);
  const fileSha256 = crypto.createHash("sha256").update(rawXml, "utf8").digest("hex");

  let parsed;
  try {
    parsed = parseInvoiceXml(rawXml);
  } catch (err) {
    return {
      filename,
      fileSha256,
      syntax: "INVALID",
      status: "FAIL",
      fraudAlert: false,
      ibanTrustStatus: "UNCHECKED",
      errors: [err.message],
      warnings: [],
      parsed: null,
    };
  }

  const errors = [];
  const warnings = [];

  if (!parsed.bt1InvoiceNumber) errors.push("EN16931-BT-1: Missing invoice number.");
  if (!parsed.bt2IssueDate) errors.push("EN16931-BT-2: Missing or invalid issue date (expected YYYY-MM-DD or YYYYMMDD).");
  if (!/^[A-Z]{3}$/.test(parsed.bt5Currency)) errors.push(`EN16931-BT-5: Invalid ISO-4217 currency '${parsed.bt5Currency}'.`);
  if (!parsed.bt10BuyerReference) errors.push("BR-DE-15 (BT-10): Missing BuyerReference / Leitweg-ID.");
  if (!parsed.bt27SellerName) errors.push("EN16931-BT-27: Missing seller legal name.");

  const vatChk = validateVatId(parsed.bt31SellerVatId);
  if (!vatChk.ok) errors.push(`EN16931-BT-31: ${vatChk.reason}`);

  const ibanChk = validateIban(parsed.bt84PayeeIban);
  if (!ibanChk.ok) errors.push(`ISO13616-BT-84: ${ibanChk.reason}`);

  // Exact integer-cent EN 16931 arithmetic checks (BR-CO-10, BR-CO-15)
  if (parsed.bt106LineSumCents === null || parsed.bt109NetTotalCents === null || parsed.bt112GrossTotalCents === null || parsed.bt115PayableCents === null) {
    errors.push("EN16931-TOTALS: Missing mandatory monetary totals (BT-106 / BT-109 / BT-112 / BT-115).");
  } else {
    if (parsed.computedLineSumCents !== null && parsed.computedLineSumCents !== parsed.bt106LineSumCents) {
      errors.push(
        `BR-CO-10: Sum of invoice lines (${(parsed.computedLineSumCents / 100).toFixed(2)}) != BT-106 LineExtensionAmount (${(parsed.bt106LineSumCents / 100).toFixed(2)}).`
      );
    }
    const taxCents = parsed.bt110TaxTotalCents ?? 0;
    if (parsed.bt109NetTotalCents + taxCents !== parsed.bt112GrossTotalCents) {
      errors.push(
        `BR-CO-15: Net (${(parsed.bt109NetTotalCents / 100).toFixed(2)}) + Tax (${(taxCents / 100).toFixed(2)}) != Gross BT-112 (${(parsed.bt112GrossTotalCents / 100).toFixed(2)}).`
      );
    }
  }

  const ibanTrust = evaluateVendorIbanTrust(parsed, knownVendors);
  if (ibanTrust.fraudAlert) {
    errors.push(ibanTrust.message);
  } else if (ibanTrust.status === "UNKNOWN_VENDOR_REVIEW") {
    if (failOnUnknownVendor) errors.push(ibanTrust.message);
    else warnings.push(ibanTrust.message);
  }

  return {
    filename,
    fileSha256,
    syntax: parsed.syntax,
    status: errors.length === 0 ? "PASS" : "FAIL",
    fraudAlert: ibanTrust.fraudAlert,
    ibanTrustStatus: ibanTrust.status,
    ibanTrustDetail: ibanTrust.message,
    errors,
    warnings,
    parsed: {
      ...parsed,
      bt84PayeeIban: ibanChk.iban,
      bt31SellerVatId: vatChk.vat,
      netEur: parsed.bt109NetTotalCents !== null ? Number((parsed.bt109NetTotalCents / 100).toFixed(2)) : null,
      taxEur: parsed.bt110TaxTotalCents !== null ? Number((parsed.bt110TaxTotalCents / 100).toFixed(2)) : null,
      grossEur: parsed.bt112GrossTotalCents !== null ? Number((parsed.bt112GrossTotalCents / 100).toFixed(2)) : null,
      payableEur: parsed.bt115PayableCents !== null ? Number((parsed.bt115PayableCents / 100).toFixed(2)) : null,
    },
  };
}

function sanitizeCsvCell(val) {
  const s = val === null || val === undefined ? "" : String(val).replace(/\x00/g, "").replace(/\r?\n/g, " ");
  const trimmed = s.replace(/^[\x00-\x20]+/, "");
  const safe = /^[=+\-@\t\r|]/.test(s) || /^[=+\-@|]/.test(trimmed) ? "'" + s : s;
  if (/[";\r\n]/.test(safe)) return '"' + safe.replace(/"/g, '""') + '"';
  return safe;
}

function fmtDeNum(v) {
  if (v === null || v === undefined) return "";
  return Number(v).toFixed(2).replace(".", ",");
}

function exportDatevSafeCsv(results) {
  const header = [
    "Dateiname", "Belegnummer", "Belegdatum", "Kreditor", "USt_IdNr", "IBAN",
    "Waehrung", "Netto_EUR", "USt_EUR", "Brutto_EUR", "Zahlbetrag_EUR",
    "Syntax", "Status", "IBAN_Fraud_Check", "Fehler", "Datei_SHA256",
  ];
  const lines = [header.join(";")];
  for (const r of results) {
    const p = r.parsed || {};
    lines.push([
      r.filename,
      p.bt1InvoiceNumber || "",
      p.bt2IssueDate || "",
      p.bt27SellerName || "",
      p.bt31SellerVatId || "",
      p.bt84PayeeIban || "",
      p.bt5Currency || "",
      fmtDeNum(p.netEur),
      fmtDeNum(p.taxEur),
      fmtDeNum(p.grossEur),
      fmtDeNum(p.payableEur),
      r.syntax,
      r.status,
      r.ibanTrustStatus,
      (r.errors || []).join(" | "),
      r.fileSha256,
    ].map(sanitizeCsvCell).join(";"));
  }
  return lines.join("\r\n") + "\r\n";
}

module.exports = {
  normalizeIban,
  validateIban,
  validateVatId,
  parseCents,
  parseInvoiceXml,
  evaluateVendorIbanTrust,
  auditInvoiceXml,
  sanitizeCsvCell,
  exportDatevSafeCsv,
};
