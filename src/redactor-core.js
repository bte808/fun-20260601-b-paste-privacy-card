export const sampleText = `Draft for support ticket:

Customer Jane Roe <jane.roe@example.com> cannot reach http://10.2.4.15/admin.
I tested with OPENAI_API_KEY=sk-demo1234567890abcdef1234567890abc and Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.demo.payload.
Local notes are in /Users/alex/Downloads/client-export/private-notes.txt.
Temporary card for billing repro: 4242 4242 4242 4242.
GitHub token in old log: ghp_0123456789abcdefghijklmnopqrstuvwxyz0123.

Please post the sanitized repro steps to the public issue.`;

const severityWeight = {
  high: 32,
  medium: 18,
  low: 8
};

export const rules = [
  {
    id: "private-key",
    label: "private key block",
    severity: "high",
    why: "Private keys are credentials. Rotate them if they were shared.",
    pattern: /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g
  },
  {
    id: "github-token",
    label: "GitHub token",
    severity: "high",
    why: "GitHub tokens can grant repository or account access.",
    pattern: /\bgh[pousr]_[A-Za-z0-9_]{20,255}\b/g
  },
  {
    id: "openai-key",
    label: "API key",
    severity: "high",
    why: "API keys can spend quota or expose account data.",
    pattern: /\b(?:sk|rk|sess)-[A-Za-z0-9_-]{20,}\b/g
  },
  {
    id: "aws-access-key",
    label: "AWS access key",
    severity: "high",
    why: "Cloud credentials can expose infrastructure or billing.",
    pattern: /\b(?:A3T[A-Z0-9]|AKIA|ASIA)[A-Z0-9]{16}\b/g
  },
  {
    id: "slack-token",
    label: "Slack token",
    severity: "high",
    why: "Chat tokens may expose workspace messages or integrations.",
    pattern: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g
  },
  {
    id: "jwt",
    label: "JWT",
    severity: "high",
    why: "JWTs can be live session or service credentials.",
    pattern: /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g
  },
  {
    id: "bearer-token",
    label: "bearer token",
    severity: "high",
    why: "Bearer tokens often provide direct authenticated access.",
    pattern: /\bBearer\s+[A-Za-z0-9._~+/=-]{18,}\b/g
  },
  {
    id: "secret-assignment",
    label: "secret assignment",
    severity: "high",
    why: "Environment secrets and passwords should not leave the trusted context.",
    pattern: /\b[A-Z0-9_-]*(?:API[_-]?KEY|ACCESS[_-]?TOKEN|AUTH[_-]?TOKEN|CLIENT[_-]?SECRET|PASSWORD|PASSWD|SECRET|PRIVATE[_-]?KEY)\s*[:=]\s*["']?[^"'\s,;]+/gi
  },
  {
    id: "email",
    label: "email address",
    severity: "medium",
    why: "Email addresses are personal data in many sharing contexts.",
    pattern: /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/gi
  },
  {
    id: "internal-url",
    label: "internal URL",
    severity: "medium",
    why: "Internal URLs reveal infrastructure names, ports, or private services.",
    pattern: /\bhttps?:\/\/(?:localhost|127\.0\.0\.1|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|[A-Za-z0-9.-]+\.(?:internal|local|lan))(?::\d+)?[^\s)"'<]*/gi
  },
  {
    id: "local-path",
    label: "local file path",
    severity: "medium",
    why: "Local paths can leak user names, project names, and private folder structure.",
    pattern: /(?:\/Users\/[^\s"'<>]+|\/home\/[^\s"'<>]+|[A-Z]:\\Users\\[^\s"'<>]+)/g
  },
  {
    id: "ipv4",
    label: "IP address",
    severity: "low",
    why: "IP addresses can reveal private infrastructure or personal network details.",
    pattern: /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g
  },
  {
    id: "phone",
    label: "phone number",
    severity: "low",
    why: "Phone numbers are personal contact data.",
    pattern: /(?:\+?\d[\d ().-]{7,}\d)/g,
    filter: (value) => {
      const digits = value.replace(/\D/g, "");
      return digits.length >= 9 && digits.length <= 15 && !passesLuhn(digits);
    }
  }
];

export function scanText(text) {
  const findings = [];
  const source = String(text || "");

  for (const rule of rules) {
    rule.pattern.lastIndex = 0;
    let match;
    while ((match = rule.pattern.exec(source)) !== null) {
      const value = match[0];
      if (rule.filter && !rule.filter(value)) continue;
      findings.push(makeFinding(rule, value, match.index));
      if (match.index === rule.pattern.lastIndex) rule.pattern.lastIndex += 1;
    }
  }

  findings.push(...findCreditCards(source));
  return resolveOverlaps(findings);
}

export function summarizeFindings(findings) {
  const groups = new Map();
  for (const finding of findings) {
    const group = groups.get(finding.ruleId) || {
      ruleId: finding.ruleId,
      label: finding.label,
      severity: finding.severity,
      why: finding.why,
      count: 0,
      examples: []
    };
    group.count += 1;
    if (group.examples.length < 2) group.examples.push(previewValue(finding.value));
    groups.set(finding.ruleId, group);
  }

  return [...groups.values()].sort((a, b) => {
    const severityDelta = severityWeight[b.severity] - severityWeight[a.severity];
    return severityDelta || b.count - a.count || a.label.localeCompare(b.label);
  });
}

export function getRiskSummary(findings) {
  const score = Math.min(
    100,
    findings.reduce((total, finding) => total + severityWeight[finding.severity], 0)
  );

  let label = "Clean";
  if (score >= 70) label = "High";
  else if (score >= 35) label = "Medium";
  else if (score > 0) label = "Low";

  return {
    score,
    label,
    findingCount: findings.length,
    typeCount: new Set(findings.map((finding) => finding.ruleId)).size
  };
}

export function maskText(text, findings = scanText(text), options = {}) {
  const source = String(text || "");
  const includeLabels = options.includeLabels !== false;
  const keepEmailDomain = Boolean(options.keepEmailDomain);
  let cursor = 0;
  let output = "";

  for (const finding of findings) {
    output += source.slice(cursor, finding.start);
    output += replacementFor(finding, { includeLabels, keepEmailDomain });
    cursor = finding.end;
  }

  output += source.slice(cursor);
  return output;
}

export function buildMarkdownReport(text, findings = scanText(text), options = {}) {
  const safeText = maskText(text, findings, options);
  const summary = getRiskSummary(findings);
  const groups = summarizeFindings(findings);
  const lines = [
    "# Paste Privacy Check",
    "",
    `Risk: ${summary.label} (${summary.score}/100)`,
    `Findings: ${summary.findingCount} across ${summary.typeCount} type(s)`,
    "",
    "## Detected items"
  ];

  if (groups.length === 0) {
    lines.push("- No obvious secrets or personal data patterns were found.");
  } else {
    for (const group of groups) {
      lines.push(
        `- ${capitalize(group.severity)}: ${group.label} x${group.count} - ${group.why}`
      );
    }
  }

  lines.push(
    "",
    "## Before sharing",
    "- Review every replacement for false positives.",
    "- Rotate real credentials if they were pasted into an untrusted tool.",
    "- Replace private hostnames and local paths with public repro steps.",
    "- Keep only the minimum context needed for the recipient.",
    "",
    "## Safe draft",
    "```text",
    safeText,
    "```"
  );

  return lines.join("\n");
}

function makeFinding(rule, value, start) {
  return {
    ruleId: rule.id,
    label: rule.label,
    severity: rule.severity,
    why: rule.why,
    value,
    start,
    end: start + value.length
  };
}

function findCreditCards(text) {
  const findings = [];
  const pattern = /\b(?:\d[ -]?){13,19}\b/g;
  let match;

  while ((match = pattern.exec(text)) !== null) {
    const value = match[0].trim();
    const digits = value.replace(/\D/g, "");
    if (digits.length >= 13 && digits.length <= 19 && passesLuhn(digits)) {
      findings.push(
        makeFinding(
          {
            id: "payment-card",
            label: "payment card number",
            severity: "high",
            why: "Payment card numbers should never be shared in ordinary logs or prompts."
          },
          value,
          match.index + match[0].indexOf(value)
        )
      );
    }
  }

  return findings;
}

function resolveOverlaps(findings) {
  const ordered = [...findings].sort((a, b) => {
    if (a.start !== b.start) return a.start - b.start;
    return b.end - b.start - (a.end - a.start);
  });
  const accepted = [];
  let lastEnd = -1;

  for (const finding of ordered) {
    if (finding.start >= lastEnd) {
      accepted.push(finding);
      lastEnd = finding.end;
    }
  }

  return accepted;
}

function replacementFor(finding, options) {
  if (finding.ruleId === "email" && options.keepEmailDomain) {
    const domain = finding.value.split("@")[1] || "domain";
    return `person@${domain.toLowerCase()}`;
  }

  if (!options.includeLabels) return "[REDACTED]";
  return `[REDACTED: ${finding.label}]`;
}

function previewValue(value) {
  const compact = value.replace(/\s+/g, " ").trim();
  if (compact.length <= 44) return compact;
  return `${compact.slice(0, 18)}...${compact.slice(-12)}`;
}

function passesLuhn(digits) {
  let sum = 0;
  let doubleDigit = false;

  for (let index = digits.length - 1; index >= 0; index -= 1) {
    let digit = Number(digits[index]);
    if (doubleDigit) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    sum += digit;
    doubleDigit = !doubleDigit;
  }

  return sum > 0 && sum % 10 === 0;
}

function capitalize(value) {
  return value.charAt(0).toUpperCase() + value.slice(1);
}
