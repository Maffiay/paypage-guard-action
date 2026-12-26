// GitHub PR Annotations, Step Summary, JSON, Pro SARIF 2.1.0, Pro QSA Evidence Pack & Tamper Alert Reporters
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { RULES, SEVERITY_ORDER } from './rules.mjs';

export const ACTION_VERSION = '1.0.0';

function escapeGitHubCommandValue(val) {
  return String(val ?? '')
    .replace(/%/g, '%25')
    .replace(/\r/g, '%0D')
    .replace(/\n/g, '%0A');
}

function escapeGitHubCommandProp(val) {
  return escapeGitHubCommandValue(val).replace(/:/g, '%3A').replace(/,/g, '%2C');
}

export function formatGitHubAnnotation(finding) {
  const level = finding.severity === 'critical' || finding.severity === 'high' ? 'error' : 'warning';
  const props = [];
  if (finding.file) props.push(`file=${escapeGitHubCommandProp(finding.file)}`);
  if (finding.line) props.push(`line=${Number(finding.line) || 1}`);
  if (finding.col) props.push(`col=${Number(finding.col) || 1}`);
  props.push(`title=${escapeGitHubCommandProp(`[${finding.ruleId}] ${finding.pciClause}`)}`);
  return `::${level} ${props.join(',')}::${escapeGitHubCommandValue(finding.message)}`;
}

export function computeComplianceScore(findings) {
  let penalty = 0;
  for (const f of findings) {
    if (f.severity === 'critical') penalty += 22;
    else if (f.severity === 'high') penalty += 12;
    else if (f.severity === 'medium') penalty += 5;
    else penalty += 2;
  }
  return Math.max(0, 100 - penalty);
}

export function summarizeCounts(findings) {
  const counts = { critical: 0, high: 0, medium: 0, low: 0, total: findings.length };
  for (const f of findings) {
    const sev = String(f.severity || 'low').toLowerCase();
    if (counts[sev] !== undefined) counts[sev]++;
  }
  return counts;
}

export function sortFindings(findings) {
  return [...findings].sort((a, b) => {
    const sevDiff = (SEVERITY_ORDER[b.severity] || 0) - (SEVERITY_ORDER[a.severity] || 0);
    if (sevDiff !== 0) return sevDiff;
    const fDiff = String(a.file || '').localeCompare(String(b.file || ''));
    if (fDiff !== 0) return fDiff;
    return (a.line || 0) - (b.line || 0);
  });
}

export function buildStepSummaryMarkdown(report) {
  const { status, score, counts, license, staticAudit, liveMonitor, findings, metadata } = report;
  const badge = status === 'pass' ? 'PASS' : 'FAIL';
  const req643Count = findings.filter((f) => f.ruleId.startsWith('PCI-643')).length;
  const req1161Count = findings.filter((f) => f.ruleId.startsWith('PCI-1161')).length;

  const lines = [
    `# PayPageGuard — PCI-DSS v4.0.1 Payment-Page CI Gate (${badge})`,
    '',
    `| Metric | Value |`,
    `| :--- | :--- |`,
    `| **Gate Status** | **${badge}** (Compliance Score: **${score}/100**) |`,
    `| **License Tier** | \`${license.tier.toUpperCase()}\`${license.keyId ? ` (\`${license.keyId}\`)` : ' (Offline Free Core)'} |`,
    `| **Files Scanned** | ${staticAudit.discovery.files.length} (discovered: ${staticAudit.discovery.totalDiscovered}) |`,
    `| **Scripts Cataloged** | ${staticAudit.scripts.length} (unauthorized: ${staticAudit.scripts.filter((s) => s.authorized === false).length}) |`,
    `| **Findings** | **${counts.total}** (Critical: ${counts.critical}, High: ${counts.high}, Medium: ${counts.medium}, Low: ${counts.low}) |`,
    `| **Req 6.4.3 Status** | ${req643Count === 0 ? 'PASS (0 findings)' : `ACTION REQUIRED (${req643Count} findings)`} |`,
    `| **Req 11.6.1 Status** | ${req1161Count === 0 ? 'PASS (0 findings)' : `${liveMonitor.tamperDetected ? 'TAMPER DETECTED' : 'ACTION REQUIRED'} (${req1161Count} findings)`} |`,
    `| **Run Timestamp (UTC)** | \`${metadata.timestamp}\` |`,
    ''
  ];

  if (staticAudit.discovery.truncatedFiles > 0 || staticAudit.truncatedScripts > 0 || liveMonitor.skippedUrls > 0) {
    lines.push(
      `> **Free Core Limit Reached**: Skipped ${staticAudit.discovery.truncatedFiles} files, ${staticAudit.truncatedScripts} scripts, and ${liveMonitor.skippedUrls} live URLs. Unlock unlimited monorepo scanning, Req 11.6.1 SHA-384 baseline tamper-diff, SARIF 2.1.0, and sealed QSA Audit Evidence Packs with an air-gapped ES256 Pro Org License ($39 one-time, zero telemetry).`,
      ''
    );
  }

  if (findings.length > 0) {
    lines.push('## Findings', '', '| Severity | Rule | Location | Message |', '| :--- | :--- | :--- | :--- |');
    for (const f of findings.slice(0, 40)) {
      const loc = `${f.file || '-'}:${f.line || 1}`;
      const msg = String(f.message).replace(/\|/g, '\\|');
      lines.push(`| **${f.severity.toUpperCase()}** | \`${f.ruleId}\` | \`${loc}\` | ${msg} |`);
    }
    if (findings.length > 40) {
      lines.push('', `_...and ${findings.length - 40} additional findings in the JSON/SARIF report._`);
    }
    lines.push('');
  } else {
    lines.push('## Findings', '', 'No PCI-DSS v4.0.1 Req 6.4.3 / 11.6.1 violations detected in this run.', '');
  }

  if (!license.isPro) {
    lines.push(
      '---',
      '**Need QSA Audit Evidence Packs, SARIF Security Tab uploads, & Weekly Req 11.6.1 SHA-384 Tamper-Diff?**',
      'Upgrade once for your entire org (air-gapped offline ES256 key, `$0/mo` recurring, zero phone-home telemetry) via `secrets.PAYPAGE_GUARD_LICENSE`.',
      ''
    );
  }

  return lines.join('\n');
}

function sarifLevel(severity) {
  if (severity === 'critical' || severity === 'high') return 'error';
  if (severity === 'medium') return 'warning';
  return 'note';
}

/**
 * Build valid SARIF 2.1.0 document for GitHub Code Scanning / Security tab (Pro).
 */
export function buildSarifReport(report) {
  const usedRuleIds = new Set(report.findings.map((f) => f.ruleId));
  const rulesList = Object.values(RULES)
    .filter((r) => usedRuleIds.size === 0 || usedRuleIds.has(r.id))
    .map((r) => ({
      id: r.id,
      name: r.id.replace(/-/g, ''),
      shortDescription: { text: r.title },
      fullDescription: { text: r.description },
      help: { text: `${r.pciClause}\nRemediation: ${r.remediation}` },
      defaultConfiguration: { level: sarifLevel(r.severity) },
      properties: {
        tags: ['security', 'pci-dss', 'pci-dss-4.0.1', r.id.startsWith('PCI-643') ? 'pci-6.4.3' : 'pci-11.6.1', r.cwe],
        precision: 'high',
        'security-severity':
          r.severity === 'critical' ? '9.2' : r.severity === 'high' ? '7.8' : r.severity === 'medium' ? '5.3' : '3.0'
      }
    }));

  const results = report.findings.map((f) => ({
    ruleId: f.ruleId,
    level: sarifLevel(f.severity),
    message: { text: `${f.message} (${f.pciClause})` },
    locations: [
      {
        physicalLocation: {
          artifactLocation: {
            uri: String(f.file || 'payment-page').replace(/\\/g, '/')
          },
          region: {
            startLine: Math.max(1, Number(f.line) || 1),
            startColumn: Math.max(1, Number(f.col) || 1)
          }
        }
      }
    ]
  }));

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'PayPageGuard',
            version: ACTION_VERSION,
            informationUri: 'https://github.com/Maffiay/paypage-guard-action',
            rules: rulesList
          }
        },
        results
      }
    ]
  };
}

function escapeCsvCell(value) {
  let str = String(value ?? '');
  // CSV formula-injection neutralization for Excel / LibreOffice / QSA spreadsheets
  if (/^[=+\-@\t\r]/.test(str)) {
    str = `'${str}`;
  }
  if (/[",\r\n]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

/**
 * Build RFC-4180 Auditor CSV Register of Payment-Page Scripts (Pro).
 */
export function buildQsaInventoryCsv(report) {
  const headers = [
    'Script_Key',
    'Kind',
    'File',
    'Line',
    'Authorized',
    'PSP_Detected',
    'Integrity_SRI_or_SHA384',
    'CrossOrigin',
    'Integrity_Method',
    'Owner',
    'Business_Justification',
    'Authorized_By',
    'Authorized_Date',
    'Review_Due_Date'
  ];

  const rows = [headers.map(escapeCsvCell).join(',')];
  for (const s of report.staticAudit.scripts) {
    const inv = s.inventoryEntry || {};
    rows.push(
      [
        s.kind === 'inline' ? s.inlineHash : s.src,
        s.kind,
        s.file,
        s.line,
        s.authorized ? 'YES' : 'NO',
        s.pspName || '',
        s.kind === 'inline' ? s.inlineHash : (s.integrity || ''),
        s.crossorigin || '',
        inv.integrity_method || '',
        inv.owner || '',
        inv.business_justification || '',
        inv.authorized_by || '',
        inv.authorized_date || '',
        inv.review_due_date || ''
      ]
        .map(escapeCsvCell)
        .join(',')
    );
  }
  return rows.join('\n') + '\n';
}

/**
 * Build QSA Audit-Ready Markdown Evidence Pack stamped with a SHA-256 tamper-evident seal (Pro).
 */
export function buildQsaEvidenceMarkdown(report) {
  const canonicalPayload = JSON.stringify({
    tool: `PayPageGuard@${ACTION_VERSION}`,
    metadata: report.metadata,
    status: report.status,
    score: report.score,
    counts: report.counts,
    scripts: report.staticAudit.scripts.map((s) => ({
      file: s.file,
      line: s.line,
      kind: s.kind,
      src: s.src,
      inlineHash: s.inlineHash,
      integrity: s.integrity,
      authorized: s.authorized
    })),
    liveSnapshots: report.liveMonitor.snapshots,
    findings: report.findings
  });
  const integritySeal = crypto.createHash('sha256').update(canonicalPayload, 'utf8').digest('hex');

  const lines = [
    '# PCI-DSS v4.0.1 Client-Side Payment-Page Compliance Evidence Report',
    '',
    '> Generated offline by **PayPageGuard Pro** (Zero outbound telemetry). Retain this artifact with your GitHub Actions run log for QSA / SAQ A-EP / SAQ D / SAQ A anti-script eligibility audit review.',
    '',
    '## 1. Execution & Chain-of-Custody Metadata',
    '',
    '| Field | Value |',
    '| :--- | :--- |',
    `| **Tool & Version** | \`PayPageGuard v${ACTION_VERSION}\` |`,
    `| **License Verification** | \`${report.license.tier.toUpperCase()}\` (\`${report.license.keyId || 'N/A'}\`, Offline ES256) |`,
    `| **Timestamp (UTC)** | \`${report.metadata.timestamp}\` |`,
    `| **Repository** | \`${report.metadata.repository}\` |`,
    `| **Git Commit SHA** | \`${report.metadata.sha}\` |`,
    `| **Git Ref / Branch** | \`${report.metadata.ref}\` |`,
    `| **Workflow / Run ID** | \`${report.metadata.workflow}\` / \`${report.metadata.runId}\` |`,
    `| **Triggering Actor** | \`${report.metadata.actor}\` |`,
    `| **Evidence SHA-256 Seal** | \`sha256:${integritySeal}\` |`,
    '',
    '## 2. PCI-DSS v4.0.1 Control Attestation Summary',
    '',
    '| Requirement | Scope Checked | Result | Findings |',
    '| :--- | :--- | :---: | :---: |',
    `| **Req 6.4.3** (Script Authorization, Written Justification, Integrity) | ${report.staticAudit.discovery.files.length} payment files, ${report.staticAudit.scripts.length} scripts | **${report.findings.some((f) => f.ruleId.startsWith('PCI-643')) ? 'FAIL' : 'PASS'}** | ${report.findings.filter((f) => f.ruleId.startsWith('PCI-643')).length} |`,
    `| **Req 11.6.1** (HTTP Security Headers & Weekly Tamper Detection) | ${report.cspAudit.discoveredPolicies.length} static CSP configs, ${report.liveMonitor.snapshots.length} live URLs | **${report.findings.some((f) => f.ruleId.startsWith('PCI-1161')) ? 'FAIL' : 'PASS'}** | ${report.findings.filter((f) => f.ruleId.startsWith('PCI-1161')).length} |`,
    `| **SAQ A Eligibility** (Jan 2025 PCI SSC Script-Attack Resistance Support) | Shift-left PR gate + CSP/SRI verification | **${report.status.toUpperCase()}** | ${report.counts.total} |`,
    '',
    '## 3. Script Inventory & Authorization Register',
    '',
    '| Script / Inline Hash | Kind | Location | Authorized | Integrity / Method | Owner | Business Justification |',
    '| :--- | :--- | :--- | :---: | :--- | :--- | :--- |'
  ];

  for (const s of report.staticAudit.scripts) {
    const inv = s.inventoryEntry || {};
    const idLabel = s.kind === 'inline' ? `\`${s.inlineHash}\`` : `\`${s.src}\``;
    const method = inv.integrity_method || (s.integrity ? 'sri' : 'none');
    lines.push(
      `| ${idLabel} | ${s.kind} | \`${s.file}:${s.line}\` | ${s.authorized ? 'YES' : 'NO'} | \`${method}\` | ${inv.owner || '-'} | ${String(inv.business_justification || '-').replace(/\|/g, '\\|')} |`
    );
  }

  lines.push('', '## 4. Live Req 11.6.1 HTTP Header & Tamper Verification Log', '');
  if (report.liveMonitor.snapshots.length === 0) {
    lines.push('_No live `target-urls` configured in this run. Configure `target-urls` + `.pci-baseline.lock.json` on a weekly cron schedule to satisfy Req 11.6.1 automated header & script tamper monitoring._', '');
  } else {
    for (const snap of report.liveMonitor.snapshots) {
      lines.push(
        `### Target: \`${snap.url}\` (HTTP ${snap.httpStatus})`,
        `- **Captured At**: \`${snap.capturedAt}\``,
        `- **Security Headers Digest**: \`${snap.headersSha384}\``,
        `- **Baseline Diff Mode**: ${report.liveMonitor.baselineDiffEnabled ? 'ACTIVE (`.pci-baseline.lock.json`)' : 'No baseline lockfile yet'}`,
        `- **Scripts Captured**: ${snap.scripts.length}`,
        ''
      );
    }
  }

  lines.push(
    '## 5. Honest Audit Scope & Shared Responsibility Disclosure',
    '',
    '- **Verified by PayPageGuard**: Source/template `<script>` inventory authorization, written business justification & review dates, SRI (`sha256`/`sha384`/`sha512`) + `crossorigin` integrity, floating CDN pinning, CSP & HTTP security header strictness, and server-delivered live payment-page HTTP header & script SHA-384 baseline tamper detection.',
    '- **Complementary Controls Recommended for Full QSA Sign-Off**: Scripts dynamically injected solely inside end-user browsers after load (e.g., via nested third-party tag managers or browser extensions) should be additionally monitored via your CSP `report-to` / `report-uri` collector, WAF, or PSP attestation.',
    '',
    `---`,
    `_Cryptographic Seal: \`sha256:${integritySeal}\`_`,
    ''
  );

  return { markdown: lines.join('\n'), integritySeal };
}

/**
 * Build Slack Block Kit + Generic Webhook Tamper Alert Payload (Pro).
 */
export function buildTamperAlertPayload(report) {
  const criticalAndHigh = report.findings.filter((f) => f.severity === 'critical' || f.severity === 'high');
  return {
    schema: 'paypage-guard/tamper-alert/v1',
    severity: report.liveMonitor.tamperDetected ? 'CRITICAL_TAMPER' : (report.counts.critical > 0 ? 'CRITICAL' : 'HIGH'),
    tamperDetected: report.liveMonitor.tamperDetected,
    repository: report.metadata.repository,
    sha: report.metadata.sha,
    timestamp: report.metadata.timestamp,
    score: report.score,
    counts: report.counts,
    driftDetails: report.liveMonitor.driftDetails || [],
    topFindings: criticalAndHigh.slice(0, 10),
    text: `[PayPageGuard] PCI-DSS v4.0.1 Alert on ${report.metadata.repository}: ${report.counts.critical} Critical, ${report.counts.high} High findings (Tamper=${report.liveMonitor.tamperDetected}).`,
    blocks: [
      {
        type: 'header',
        text: {
          type: 'plain_text',
          text: report.liveMonitor.tamperDetected
            ? 'PCI-DSS 11.6.1 TAMPER ALERT: Payment Page Modified'
            : 'PCI-DSS 6.4.3 / 11.6.1 CI Gate Failed'
        }
      },
      {
        type: 'section',
        text: {
          type: 'mrkdwn',
          text: `*Repo:* \`${report.metadata.repository}\`\n*Commit:* \`${report.metadata.sha.slice(0, 12)}\`\n*Score:* ${report.score}/100 | *Critical:* ${report.counts.critical} | *High:* ${report.counts.high}`
        }
      }
    ]
  };
}

export function writeGitHubOutput(outputFile, kvMap) {
  if (!outputFile) return;
  const lines = [];
  for (const [key, val] of Object.entries(kvMap)) {
    const str = String(val ?? '');
    if (str.includes('\n')) {
      const delim = `EOF_${crypto.randomBytes(8).toString('hex')}`;
      lines.push(`${key}<<${delim}`, str, delim);
    } else {
      lines.push(`${key}=${str}`);
    }
  }
  fs.appendFileSync(outputFile, lines.join('\n') + '\n', 'utf8');
}

export function writeArtifacts(outputDir, report) {
  fs.mkdirSync(outputDir, { recursive: true });
  const paths = {
    reportPath: path.join(outputDir, 'paypage-guard-report.json'),
    sarifPath: '',
    evidencePath: '',
    csvPath: '',
    tamperAlertPath: ''
  };

  fs.writeFileSync(paths.reportPath, JSON.stringify(report, null, 2) + '\n', 'utf8');

  if (report.license.isPro) {
    paths.sarifPath = path.join(outputDir, 'paypage-guard.sarif');
    fs.writeFileSync(paths.sarifPath, JSON.stringify(buildSarifReport(report), null, 2) + '\n', 'utf8');

    const { markdown, integritySeal } = buildQsaEvidenceMarkdown(report);
    paths.evidencePath = path.join(outputDir, 'qsa-evidence-report.md');
    paths.evidenceSeal = integritySeal;
    fs.writeFileSync(paths.evidencePath, markdown, 'utf8');

    paths.csvPath = path.join(outputDir, 'pci-script-inventory-register.csv');
    fs.writeFileSync(paths.csvPath, buildQsaInventoryCsv(report), 'utf8');

    if (report.liveMonitor.tamperDetected || report.counts.critical > 0 || report.counts.high > 0) {
      paths.tamperAlertPath = path.join(outputDir, 'tamper-alert.json');
      fs.writeFileSync(paths.tamperAlertPath, JSON.stringify(buildTamperAlertPayload(report), null, 2) + '\n', 'utf8');
    }
  }

  return paths;
}
