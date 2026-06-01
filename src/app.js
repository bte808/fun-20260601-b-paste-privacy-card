import {
  buildMarkdownReport,
  getRiskSummary,
  maskText,
  sampleText,
  scanText,
  summarizeFindings
} from "./redactor-core.js";

const storageKey = "paste-privacy-card:v1";

const elements = {
  source: document.querySelector('[data-testid="source-text"]'),
  safe: document.querySelector('[data-testid="safe-text"]'),
  report: document.querySelector('[data-testid="report-text"]'),
  loadSample: document.querySelector('[data-testid="load-sample"]'),
  scan: document.querySelector('[data-testid="scan-button"]'),
  reset: document.querySelector('[data-testid="reset-button"]'),
  copySafe: document.querySelector('[data-testid="copy-safe"]'),
  downloadReport: document.querySelector('[data-testid="download-report"]'),
  includeLabels: document.querySelector('[data-testid="include-labels"]'),
  keepEmailDomain: document.querySelector('[data-testid="keep-email-domain"]'),
  riskLabel: document.querySelector('[data-testid="risk-label"]'),
  findingCount: document.querySelector('[data-testid="finding-count"]'),
  typeCount: document.querySelector('[data-testid="type-count"]'),
  meter: document.querySelector('[data-testid="risk-meter-bar"]'),
  status: document.querySelector('[data-testid="status"]'),
  findingsList: document.querySelector('[data-testid="findings-list"]')
};

hydrate();
render();

elements.source.addEventListener("input", () => {
  persist();
  render();
});
elements.includeLabels.addEventListener("change", render);
elements.keepEmailDomain.addEventListener("change", render);
elements.scan.addEventListener("click", () => render());
elements.loadSample.addEventListener("click", () => {
  elements.source.value = sampleText;
  persist();
  render("Sample loaded.");
});
elements.reset.addEventListener("click", () => {
  elements.source.value = "";
  persist();
  render("Draft cleared.");
});
elements.copySafe.addEventListener("click", async () => {
  await copyText(elements.safe.value);
  render("Safe draft copied.");
});
elements.downloadReport.addEventListener("click", () => {
  downloadText(elements.report.value, "paste-privacy-check.md");
  render("Markdown report downloaded.");
});

function render(message) {
  const options = currentOptions();
  const findings = scanText(elements.source.value);
  const summary = getRiskSummary(findings);
  const safeText = maskText(elements.source.value, findings, options);
  const report = buildMarkdownReport(elements.source.value, findings, options);

  elements.safe.value = safeText;
  elements.report.value = report;
  elements.riskLabel.textContent = summary.label;
  elements.findingCount.textContent = String(summary.findingCount);
  elements.typeCount.textContent = String(summary.typeCount);
  elements.meter.style.width = `${summary.score}%`;
  elements.meter.style.background = meterColor(summary.score);
  elements.status.textContent =
    message || statusFor(summary.findingCount, summary.typeCount, summary.label);
  renderFindings(summarizeFindings(findings));
}

function renderFindings(groups) {
  elements.findingsList.textContent = "";

  if (groups.length === 0) {
    const row = document.createElement("article");
    row.className = "finding-row clean";
    row.innerHTML = `
      <div class="finding-row__head">
        <span>No obvious risky patterns</span>
        <span>0</span>
      </div>
      <p>Still review names, screenshots, and business context manually.</p>
    `;
    elements.findingsList.append(row);
    return;
  }

  for (const group of groups) {
    const row = document.createElement("article");
    row.className = `finding-row ${group.severity}`;

    const examples = group.examples
      .map((example) => `<code>${escapeHtml(example)}</code>`)
      .join(" ");

    row.innerHTML = `
      <div class="finding-row__head">
        <span>${escapeHtml(group.label)}</span>
        <span>${group.count} ${group.severity}</span>
      </div>
      <p>${escapeHtml(group.why)}</p>
      <p>Example: ${examples}</p>
    `;
    elements.findingsList.append(row);
  }
}

function hydrate() {
  const saved = readSavedDraft();
  elements.source.value = saved || sampleText;
}

function persist() {
  try {
    localStorage.setItem(storageKey, elements.source.value);
  } catch {
    // Local storage can be disabled in private windows; the scanner still works.
  }
}

function readSavedDraft() {
  try {
    return localStorage.getItem(storageKey);
  } catch {
    return "";
  }
}

function currentOptions() {
  return {
    includeLabels: elements.includeLabels.checked,
    keepEmailDomain: elements.keepEmailDomain.checked
  };
}

function statusFor(count, typeCount, label) {
  if (count === 0) return "No obvious patterns found. Manual review is still needed.";
  return `${label} risk: ${count} finding(s) across ${typeCount} type(s).`;
}

function meterColor(score) {
  if (score >= 70) return "var(--red)";
  if (score >= 35) return "var(--amber)";
  if (score > 0) return "var(--blue)";
  return "var(--green)";
}

async function copyText(text) {
  if (navigator.clipboard?.writeText) {
    await navigator.clipboard.writeText(text);
    return;
  }

  const helper = document.createElement("textarea");
  helper.value = text;
  helper.setAttribute("readonly", "");
  helper.style.position = "fixed";
  helper.style.left = "-9999px";
  document.body.append(helper);
  helper.select();
  document.execCommand("copy");
  helper.remove();
}

function downloadText(text, filename) {
  const blob = new Blob([text], { type: "text/markdown;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.append(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}

function escapeHtml(value) {
  return String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}
