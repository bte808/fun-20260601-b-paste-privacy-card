import assert from "node:assert/strict";
import {
  buildMarkdownReport,
  getRiskSummary,
  maskText,
  sampleText,
  scanText,
  summarizeFindings
} from "../src/redactor-core.js";

const findings = scanText(sampleText);
const labels = new Set(findings.map((finding) => finding.ruleId));

assert.equal(labels.has("email"), true, "detects email address");
assert.equal(labels.has("internal-url"), true, "detects internal URL");
assert.equal(labels.has("local-path"), true, "detects local path");
assert.equal(labels.has("secret-assignment"), true, "detects env-style secret");
assert.equal(labels.has("payment-card"), true, "detects Luhn-valid card");
assert.equal(labels.has("github-token"), true, "detects GitHub token");

const summary = getRiskSummary(findings);
assert.equal(summary.label, "High");
assert.equal(summary.findingCount >= 6, true);
assert.equal(summary.typeCount >= 6, true);

const safeDraft = maskText(sampleText, findings, { includeLabels: true });
assert.equal(safeDraft.includes("jane.roe@example.com"), false);
assert.equal(safeDraft.includes("4242 4242 4242 4242"), false);
assert.equal(safeDraft.includes("ghp_0123456789abcdefghijklmnopqrstuvwxyz0123"), false);
assert.equal(safeDraft.includes("[REDACTED: email address]"), true);

const domainSafe = maskText("Contact jane.roe@example.com", scanText("Contact jane.roe@example.com"), {
  keepEmailDomain: true
});
assert.equal(domainSafe, "Contact person@example.com");

const clean = scanText("Public repro: open the settings page and click Save.");
assert.equal(clean.length, 0);
assert.equal(getRiskSummary(clean).label, "Clean");

const groups = summarizeFindings(findings);
assert.equal(groups[0].severity, "high");

const report = buildMarkdownReport(sampleText, findings);
assert.equal(report.includes("# Paste Privacy Check"), true);
assert.equal(report.includes("## Before sharing"), true);
assert.equal(report.includes("Safe draft"), true);

console.log(`core ok: ${findings.length} findings across ${summary.typeCount} types`);
