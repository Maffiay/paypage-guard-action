// PayPageGuard Main GitHub Action & CLI Entrypoint (Zero Dependencies, Node 24)
import fs from 'node:fs';
import path from 'node:path';
import { RULES, severityMeetsThreshold } from './rules.mjs';
import { verifyLicenseKey } from './license.mjs';
import { auditStaticPaymentPages, buildDraftInventory } from './scanner.mjs';
import { scanStaticCspConfigs } from './csp.mjs';
import { runLiveMonitor } from './live-monitor.mjs';
import {
  ACTION_VERSION,
  formatGitHubAnnotation,
  computeComplianceScore,
  summarizeCounts,
  sortFindings,
  buildStepSummaryMarkdown,
  writeGitHubOutput,
  writeArtifacts
} from './reporters.mjs';

function getInput(name, fallback = '') {
  const envKey = `INPUT_${name.replace(/ /g, '_').toUpperCase()}`;
  const envKeyUnderscore = `INPUT_${name.replace(/[- ]/g, '_').toUpperCase()}`;
  const raw = process.env[envKey] ?? process.env[envKeyUnderscore];
  if (raw === undefined || raw === '') return fallback;
  return String(raw).trim();
}

function getBoolInput(name, fallback = false) {
  const val = getInput(name, '');
  if (!val) return fallback;
  return ['true', '1', 'yes', 'on'].includes(val.toLowerCase());
}

function getListInput(name) {
  const raw = getInput(name, '');
  if (!raw) return [];
  return raw
    .split(/[\r\n,]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

/**
 * Core programmatic runner (invoked by both CLI/Action entrypoint and automated tests).
 */
export async function runPayPageGuard(config = {}) {
  const rootDir = path.resolve(config.rootDir || process.env.GITHUB_WORKSPACE || process.cwd());
  const paths = config.paths ?? getInput('paths', '.');
  const inventoryPath = config.inventoryPath ?? getInput('inventory-path', '.pci-script-inventory.json');
  const allowedDomains = config.allowedDomains ?? getListInput('allowed-domains');
  const requireSri = config.requireSri ?? getBoolInput('require-sri', true);
  const checkCsp = config.checkCsp ?? getBoolInput('check-csp', true);
  const failOn = String(config.failOn ?? getInput('fail-on', 'high')).toLowerCase();
  const outputDir = path.resolve(rootDir, config.outputDir ?? getInput('output-dir', '.paypage-guard-report'));
  const targetUrls = config.targetUrls ?? getListInput('target-urls');
  const baselinePath = config.baselinePath ?? getInput('baseline-path', '.pci-baseline.lock.json');
  const updateBaseline = config.updateBaseline ?? getBoolInput('update-baseline', false);
  const hashExternalScripts = config.hashExternalScripts ?? getBoolInput('hash-external-scripts', true);
  const generateInventory = config.generateInventory ?? getBoolInput('generate-inventory', false);
  const allowInsecureLocalhost = config.allowInsecureLocalhost ?? getBoolInput('allow-insecure-localhost', false);
  const licenseKey = config.licenseKey ?? (getInput('license-key', '') || process.env.PAYPAGE_GUARD_LICENSE || '');
  const now = config.now instanceof Date ? config.now : new Date();

  const license = verifyLicenseKey(licenseKey, {
    publicKeyPem: config.publicKeyPem,
    repoOwner: config.repoOwner || process.env.GITHUB_REPOSITORY_OWNER || '',
    now
  });

  // 1. Req 6.4.3 Static Payment-Page Scan
  const staticAudit = auditStaticPaymentPages({
    rootDir,
    paths,
    inventoryPath,
    allowedDomains,
    requireSri,
    isPro: license.isPro,
    now
  });

  // 2. Static CSP & Header Config Audit
  const cspAudit = checkCsp
    ? scanStaticCspConfigs(rootDir, staticAudit.metaCspEntries)
    : { checkedConfigs: [], discoveredPolicies: [], findings: [] };

  // 3. Req 11.6.1 Live URL Monitor (Free: 1 URL header check; Pro: unlimited URLs + SHA-384 baseline tamper-diff)
  const liveMonitor = await runLiveMonitor({
    rootDir,
    targetUrls,
    baselinePath,
    updateBaseline,
    hashExternalScripts,
    allowInsecureLocalhost,
    isPro: license.isPro,
    timeoutMs: config.timeoutMs || 10000
  });

  // If check-csp is enabled and ZERO CSP policies exist across static files, hosting configs, AND live URLs
  const allFindings = [...staticAudit.findings, ...cspAudit.findings, ...liveMonitor.findings];
  if (
    checkCsp &&
    cspAudit.discoveredPolicies.length === 0 &&
    liveMonitor.snapshots.length === 0 &&
    staticAudit.discovery.files.length > 0 &&
    !allFindings.some((f) => f.ruleId === 'PCI-1161-001')
  ) {
    allFindings.push({
      ruleId: 'PCI-1161-001',
      severity: RULES['PCI-1161-001'].severity,
      pciClause: RULES['PCI-1161-001'].pciClause,
      file: staticAudit.discovery.files[0].rel,
      line: 1,
      col: 1,
      message: 'No Content-Security-Policy found in scanned payment pages or hosting config files (vercel.json, netlify.toml, _headers, nginx.conf, next.config.*).',
      remediation: RULES['PCI-1161-001'].remediation
    });
  }

  const findings = sortFindings(allFindings);
  const counts = summarizeCounts(findings);
  const score = computeComplianceScore(findings);

  const shouldFail =
    failOn !== 'none' &&
    findings.some((f) => severityMeetsThreshold(f.severity, failOn));
  const status = shouldFail ? 'fail' : 'pass';

  const metadata = {
    version: ACTION_VERSION,
    timestamp: now.toISOString(),
    repository: process.env.GITHUB_REPOSITORY || path.basename(rootDir),
    sha: process.env.GITHUB_SHA || 'local-dev',
    ref: process.env.GITHUB_REF || 'local',
    workflow: process.env.GITHUB_WORKFLOW || 'PayPageGuard CLI',
    runId: process.env.GITHUB_RUN_ID || 'local-run',
    actor: process.env.GITHUB_ACTOR || 'local'
  };

  const report = {
    schema: 'paypage-guard/report/v1',
    status,
    score,
    failOn,
    counts,
    license,
    metadata,
    staticAudit: {
      discovery: {
        totalDiscovered: staticAudit.discovery.totalDiscovered,
        filesScanned: staticAudit.discovery.files.length,
        truncatedFiles: staticAudit.discovery.truncatedFiles,
        files: staticAudit.discovery.files.map((f) => f.rel)
      },
      inventoryExists: staticAudit.inventory.exists,
      scripts: staticAudit.scripts,
      truncatedScripts: staticAudit.truncatedScripts,
      dynamicSinksCount: staticAudit.dynamicSinks.length
    },
    cspAudit: {
      checkedConfigs: cspAudit.checkedConfigs,
      discoveredPolicies: cspAudit.discoveredPolicies
    },
    liveMonitor: {
      enabled: liveMonitor.enabled,
      baselineDiffEnabled: liveMonitor.baselineDiffEnabled,
      writtenBaselinePath: liveMonitor.writtenBaselinePath || null,
      tamperDetected: liveMonitor.tamperDetected,
      skippedUrls: liveMonitor.skippedUrls,
      snapshots: liveMonitor.snapshots,
      driftDetails: liveMonitor.driftDetails || []
    },
    findings
  };

  // Optional Pro Inventory Bootstrap
  let draftInventoryPath = '';
  if (generateInventory && license.isPro) {
    fs.mkdirSync(outputDir, { recursive: true });
    draftInventoryPath = path.join(outputDir, 'draft-.pci-script-inventory.json');
    const draft = buildDraftInventory(staticAudit.scripts, now.toISOString().slice(0, 10));
    fs.writeFileSync(draftInventoryPath, JSON.stringify(draft, null, 2) + '\n', 'utf8');
  }

  const artifacts = writeArtifacts(outputDir, report);
  const summaryMarkdown = buildStepSummaryMarkdown(report);
  const annotations = findings.map(formatGitHubAnnotation);

  return {
    report,
    artifacts: { ...artifacts, draftInventoryPath },
    summaryMarkdown,
    annotations,
    exitCode: shouldFail ? 1 : 0
  };
}

export async function main() {
  const result = await runPayPageGuard();
  const { report, artifacts, summaryMarkdown, annotations, exitCode } = result;

  // Print clean human/CI header (never print raw license key!)
  console.log(`PayPageGuard v${ACTION_VERSION} | Tier: ${report.license.tier.toUpperCase()} | ${report.license.reason}`);
  console.log(
    `Scanned ${report.staticAudit.discovery.filesScanned} file(s), ${report.staticAudit.scripts.length} script(s), ${report.liveMonitor.snapshots.length} live URL(s). Score: ${report.score}/100 | Findings: ${report.counts.total} (Critical=${report.counts.critical}, High=${report.counts.high}, Medium=${report.counts.medium}).`
  );

  for (const line of annotations) {
    console.log(line);
  }

  if (process.env.GITHUB_STEP_SUMMARY) {
    fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, summaryMarkdown + '\n', 'utf8');
  }

  if (process.env.GITHUB_OUTPUT) {
    writeGitHubOutput(process.env.GITHUB_OUTPUT, {
      status: report.status,
      score: report.score,
      'findings-count': report.counts.total,
      'critical-count': report.counts.critical,
      'high-count': report.counts.high,
      'scripts-found': report.staticAudit.scripts.length,
      'unauthorized-scripts': report.staticAudit.scripts.filter((s) => s.authorized === false).length,
      'tamper-detected': report.liveMonitor.tamperDetected ? 'true' : 'false',
      'license-tier': report.license.tier,
      'report-path': artifacts.reportPath,
      'sarif-path': artifacts.sarifPath || '',
      'evidence-path': artifacts.evidencePath || '',
      'csv-path': artifacts.csvPath || '',
      'tamper-alert-path': artifacts.tamperAlertPath || ''
    });
  }

  if (exitCode !== 0) {
    process.exitCode = exitCode;
  }
}

// Auto-execute when invoked directly (Node ESM or bundled CJS)
const isBundledDirect = typeof __IS_DIRECT_EXEC__ !== 'undefined' && __IS_DIRECT_EXEC__;
const isDirectEsm =
  typeof __IS_DIRECT_EXEC__ === 'undefined' &&
  process.argv[1] &&
  path.resolve(process.argv[1]).toLowerCase().endsWith('index.mjs');

if (isBundledDirect || isDirectEsm) {
  main().catch((err) => {
    console.error(`::error title=PayPageGuard Fatal Error::${err.message}`);
    process.exitCode = 1;
  });
}
