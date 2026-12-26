// Comprehensive PayPageGuard Test Suite (Zero External Dependencies — node --test)
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import { verifyLicenseKey } from '../src/license.mjs';
import { extractFromSource, sha384Sri, isValidSriHash, isFloatingCdnUrl, buildDraftInventory } from '../src/scanner.mjs';
import { auditCspPolicy, auditSecurityHeadersMap } from '../src/csp.mjs';
import { validateTargetUrl } from '../src/live-monitor.mjs';
import { buildQsaInventoryCsv, buildSarifReport, buildQsaEvidenceMarkdown } from '../src/reporters.mjs';
import { runPayPageGuard } from '../src/index.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const actionDir = path.resolve(__dirname, '..');
const distPath = path.join(actionDir, 'dist', 'index.js');
const examplesDir = path.join(actionDir, 'examples');

function toBase64Url(buf) {
  return Buffer.from(buf).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function makeTestKeypairAndToken(payloadOverrides = {}) {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const pubPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const payload = {
    product: 'paypage-guard',
    tier: 'team',
    keyId: 'PPG-TEST-001',
    org: '*',
    maxRepos: -1,
    issuedAt: '2026-12-26',
    expiresAt: null,
    ...payloadOverrides
  };
  const payloadB64 = toBase64Url(Buffer.from(JSON.stringify(payload), 'utf8'));
  const sig = crypto.sign('sha256', Buffer.from(`PPGPRO-1.${payloadB64}`, 'utf8'), {
    key: privateKey,
    dsaEncoding: 'ieee-p1363'
  });
  return {
    publicKeyPem: pubPem,
    token: `PPGPRO-1.${payloadB64}.${toBase64Url(sig)}`
  };
}

function makeTempDir(prefix = 'ppg-test-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

test('1. Offline ES256 license verification: valid, tampered, forged, expired, org-scoped, empty', () => {
  // Empty -> Free
  const free = verifyLicenseKey('');
  assert.equal(free.isPro, false);
  assert.equal(free.tier, 'free');

  // Valid Team
  const { publicKeyPem, token } = makeTestKeypairAndToken({ tier: 'team', keyId: 'PPG-TEAM-42' });
  const ok = verifyLicenseKey(token, { publicKeyPem });
  assert.equal(ok.valid, true);
  assert.equal(ok.isPro, true);
  assert.equal(ok.tier, 'team');
  assert.equal(ok.keyId, 'PPG-TEAM-42');

  // Tampered payload rejected
  const parts = token.split('.');
  const fakePayload = toBase64Url(Buffer.from(JSON.stringify({ product: 'paypage-guard', tier: 'agency', keyId: 'HACK' })));
  const tampered = verifyLicenseKey(`${parts[0]}.${fakePayload}.${parts[2]}`, { publicKeyPem });
  assert.equal(tampered.valid, false);
  assert.equal(tampered.isPro, false);

  // Wrong public key rejected
  const otherPair = makeTestKeypairAndToken();
  const wrongKey = verifyLicenseKey(token, { publicKeyPem: otherPair.publicKeyPem });
  assert.equal(wrongKey.valid, false);

  // Expired token rejected
  const exp = makeTestKeypairAndToken({ expiresAt: '2025-01-01' });
  const expRes = verifyLicenseKey(exp.token, { publicKeyPem: exp.publicKeyPem, now: new Date('2026-12-26T00:00:00Z') });
  assert.equal(expRes.valid, false);
  assert.match(expRes.reason, /expired/i);

  // Org-scoped enforcement
  const scoped = makeTestKeypairAndToken({ org: 'acme-payments' });
  assert.equal(verifyLicenseKey(scoped.token, { publicKeyPem: scoped.publicKeyPem, repoOwner: 'ACME-PAYMENTS' }).isPro, true);
  assert.equal(verifyLicenseKey(scoped.token, { publicKeyPem: scoped.publicKeyPem, repoOwner: 'other-org' }).isPro, false);
});

test('2. Static extractor handles Next.js <Script>, HTML comments, JSON-LD, SRI, floating CDNs, and dynamic sinks', () => {
  const sample = `
    <!-- <script src="http://commented-out.example.com/bad.js"></script> -->
    <script type="application/ld+json">{"@type":"Product"}</script>
    <Script src={"https://js.stripe.com/v3/"} strategy="afterInteractive" />
    <script src="https://cdn.jsdelivr.net/npm/pkg@latest/index.js"></script>
    <script>console.log("inline");</script>
    <script>const x = document.createElement('script');</script>
  `;
  const res = extractFromSource(sample, 'checkout.tsx');
  assert.equal(res.scripts.length, 4, 'Commented script and JSON-LD must be ignored');
  assert.equal(res.scripts[0].pspName, 'Stripe.js');
  assert.equal(isFloatingCdnUrl(res.scripts[1].src), true);
  assert.equal(res.scripts[2].kind, 'inline');
  assert.ok(isValidSriHash(res.scripts[2].inlineHash));
  assert.equal(res.dynamicSinks.length, 1);
  assert.equal(res.dynamicSinks[0].sink, 'document.createElement("script")');
});

test('3. CSP auditor catches unsafe-inline, unsafe-eval, wildcard, missing object-src/report-to, and respects strict-dynamic', () => {
  const weak = auditCspPolicy("default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval' * http://x.test;");
  assert.ok(weak.findings.some((f) => f.ruleId === 'PCI-1161-002' && f.message.includes("'unsafe-inline'") && f.message.includes("'unsafe-eval'")));
  assert.ok(weak.findings.some((f) => f.ruleId === 'PCI-1161-003'));

  // strict-dynamic + nonce allows 'unsafe-inline' backward-compat fallback per CSP3
  const modernStrict = auditCspPolicy(
    "default-src 'self'; script-src 'strict-dynamic' 'nonce-rAnd0m12345' 'unsafe-inline' https://js.stripe.com; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; report-to csp-ep"
  );
  assert.equal(modernStrict.findings.length, 0);

  const missingHdrs = auditSecurityHeadersMap({});
  assert.ok(missingHdrs.findings.some((f) => f.ruleId === 'PCI-1161-001'));
  assert.ok(missingHdrs.findings.some((f) => f.ruleId === 'PCI-1161-004'));
});

test('4. Compliant checkout fixture passes with 100/100 score (Stripe.js dynamic loader smart CSP exemption)', async () => {
  const outDir = makeTempDir('ppg-compliant-');
  const res = await runPayPageGuard({
    rootDir: path.join(examplesDir, 'compliant-checkout'),
    paths: 'checkout.html',
    inventoryPath: '.pci-script-inventory.json',
    outputDir: outDir,
    now: new Date('2026-12-26T15:00:00Z')
  });
  assert.equal(res.report.status, 'pass');
  assert.equal(res.report.score, 100);
  assert.equal(res.report.counts.total, 0);
  assert.equal(res.exitCode, 0);
  fs.rmSync(outDir, { recursive: true, force: true });
});

test('5. Vulnerable checkout fixture catches all Req 6.4.3 & 11.6.1 violations + Pro emits SARIF, QSA Evidence Seal, CSV & Draft Inventory', async () => {
  const outDir = makeTempDir('ppg-vuln-');
  const { publicKeyPem, token } = makeTestKeypairAndToken({ tier: 'agency', keyId: 'PPG-TEST-AGENCY-01' });

  const res = await runPayPageGuard({
    rootDir: path.join(examplesDir, 'vulnerable-checkout'),
    paths: 'checkout.html',
    inventoryPath: '.pci-script-inventory.json',
    outputDir: outDir,
    licenseKey: token,
    publicKeyPem,
    generateInventory: true,
    now: new Date('2026-12-26T15:00:00Z')
  });

  assert.equal(res.report.status, 'fail');
  assert.equal(res.exitCode, 1);
  assert.equal(res.report.license.isPro, true);

  const hitRules = new Set(res.report.findings.map((f) => f.ruleId));
  for (const expected of ['PCI-643-001', 'PCI-643-002', 'PCI-643-003', 'PCI-643-004', 'PCI-643-005', 'PCI-643-006', 'PCI-643-007', 'PCI-643-008', 'PCI-1161-002', 'PCI-1161-003']) {
    assert.ok(hitRules.has(expected), `Expected rule ${expected} to trigger, got: ${[...hitRules].join(', ')}`);
  }

  // Pro Artifacts generated & valid
  assert.ok(fs.existsSync(res.artifacts.sarifPath));
  assert.ok(fs.existsSync(res.artifacts.evidencePath));
  assert.ok(fs.existsSync(res.artifacts.csvPath));
  assert.ok(fs.existsSync(res.artifacts.tamperAlertPath));
  assert.ok(fs.existsSync(res.artifacts.draftInventoryPath));

  const sarif = JSON.parse(fs.readFileSync(res.artifacts.sarifPath, 'utf8'));
  assert.equal(sarif.version, '2.1.0');
  assert.equal(sarif.runs[0].tool.driver.name, 'PayPageGuard');
  assert.equal(sarif.runs[0].results.length, res.report.findings.length);

  const evidenceMd = fs.readFileSync(res.artifacts.evidencePath, 'utf8');
  assert.match(evidenceMd, /sha256:[a-f0-9]{64}/);
  assert.match(evidenceMd, /Honest Audit Scope/);

  fs.rmSync(outDir, { recursive: true, force: true });
});

test('6. Live Req 11.6.1 HTTP Server Test: captures baseline lockfile, then detects live header + script SHA-384 tamper!', async () => {
  let tampered = false;
  const server = http.createServer((req, res) => {
    if (req.url === '/app.js') {
      res.writeHead(200, { 'Content-Type': 'application/javascript' });
      res.end(tampered ? 'console.log("SKIMMER_INJECTED");' : 'console.log("clean-checkout-v1");');
      return;
    }
    const csp = tampered
      ? "default-src 'self'; script-src 'self' https://evil-skimmer.example; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; report-to csp"
      : "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; report-to csp";
    res.writeHead(200, {
      'Content-Type': 'text/html',
      'Content-Security-Policy': csp,
      'Strict-Transport-Security': 'max-age=63072000; includeSubDomains',
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'strict-origin-when-cross-origin'
    });
    res.end(`<!doctype html><html><head><script src="/app.js"></script></head><body>Checkout</body></html>`);
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}/checkout`;
  const workDir = makeTempDir('ppg-live-');
  const { publicKeyPem, token } = makeTestKeypairAndToken({ tier: 'team', keyId: 'PPG-LIVE-01' });

  try {
    // SSRF & non-HTTPS protection checks
    assert.throws(() => validateTargetUrl('https://169.254.169.254/latest/meta-data'), /SSRF/i);
    assert.throws(() => validateTargetUrl('http://example.com/checkout'), /non-HTTPS/i);

    // Step 1: Establish approved baseline lockfile (clean server)
    const cleanRun = await runPayPageGuard({
      rootDir: workDir,
      paths: 'nonexistent-static',
      targetUrls: [baseUrl],
      baselinePath: '.pci-baseline.lock.json',
      updateBaseline: true,
      hashExternalScripts: true,
      allowInsecureLocalhost: true,
      licenseKey: token,
      publicKeyPem
    });
    assert.equal(cleanRun.report.status, 'pass');
    assert.equal(cleanRun.report.liveMonitor.tamperDetected, false);
    assert.ok(fs.existsSync(path.join(workDir, '.pci-baseline.lock.json')));

    // Step 2: Simulate Magecart attack (modified CSP header + modified /app.js script bytes!)
    tampered = true;
    const tamperRun = await runPayPageGuard({
      rootDir: workDir,
      paths: 'nonexistent-static',
      targetUrls: [baseUrl],
      baselinePath: '.pci-baseline.lock.json',
      updateBaseline: false,
      hashExternalScripts: true,
      allowInsecureLocalhost: true,
      licenseKey: token,
      publicKeyPem
    });
    assert.equal(tamperRun.report.status, 'fail');
    assert.equal(tamperRun.report.liveMonitor.tamperDetected, true);
    const rules = new Set(tamperRun.report.findings.map((f) => f.ruleId));
    assert.ok(rules.has('PCI-1161-005'), 'Must detect modified CSP HTTP header');
    assert.ok(rules.has('PCI-1161-006'), 'Must detect modified /app.js SHA-384 payload');
    assert.ok(fs.existsSync(tamperRun.artifacts.tamperAlertPath));
  } finally {
    server.close();
    fs.rmSync(workDir, { recursive: true, force: true });
  }
});

test('7. CSV reporter neutralizes spreadsheet formula injection (=, +, -, @)', () => {
  const csv = buildQsaInventoryCsv({
    staticAudit: {
      scripts: [
        {
          kind: 'external',
          src: 'https://cdn.example.com/a.js',
          file: 'checkout.html',
          line: 5,
          authorized: true,
          integrity: 'sha384-abc',
          inventoryEntry: {
            owner: '=CMD|calc',
            business_justification: '+SUM(1,2) justification'
          }
        }
      ]
    }
  });
  assert.match(csv, /'=CMD\|calc/);
  assert.match(csv, /'\+SUM\(1,2\)/);
});

test('8. Compiled single-file dist/index.js child-process E2E with GITHUB_OUTPUT, GITHUB_STEP_SUMMARY & secret-safe license handling', () => {
  assert.ok(fs.existsSync(distPath), 'dist/index.js must exist before running E2E test');
  execFileSync(process.execPath, ['--check', distPath]);

  const tmp = makeTempDir('ppg-dist-e2e-');
  const ghOut = path.join(tmp, 'gh_output.txt');
  const ghSum = path.join(tmp, 'gh_summary.md');
  const outDir = path.join(tmp, 'artifacts');
  fs.writeFileSync(ghOut, '', 'utf8');
  fs.writeFileSync(ghSum, '', 'utf8');

  // E2E Case A: Vulnerable checkout via compiled dist/index.js (also verify unverified key never leaks to stdout)
  const suppliedKey = (process.env.PAYPAGE_GUARD_TEST_LICENSE || '').trim();
  const { token: unverifiedTestToken } = makeTestKeypairAndToken({ tier: 'team', keyId: 'PPG-E2E-UNVERIFIED' });
  const testLicenseInput = suppliedKey || unverifiedTestToken;

  const procFail = spawnSync(process.execPath, [distPath], {
    cwd: path.join(examplesDir, 'vulnerable-checkout'),
    env: {
      ...process.env,
      GITHUB_WORKSPACE: path.join(examplesDir, 'vulnerable-checkout'),
      GITHUB_OUTPUT: ghOut,
      GITHUB_STEP_SUMMARY: ghSum,
      GITHUB_REPOSITORY: 'Maffiay/demo-checkout',
      GITHUB_SHA: 'abc1234567890',
      INPUT_PATHS: 'checkout.html',
      'INPUT_INVENTORY-PATH': '.pci-script-inventory.json',
      'INPUT_OUTPUT-DIR': outDir,
      'INPUT_LICENSE-KEY': testLicenseInput
    },
    encoding: 'utf8'
  });

  assert.equal(procFail.status, 1, `Expected exit code 1 on vulnerable checkout. stderr: ${procFail.stderr}`);
  assert.match(procFail.stdout, /::error file=checkout\.html/);
  assert.ok(!procFail.stdout.includes(testLicenseInput), 'SECURITY: raw license key must NEVER be printed to stdout');

  const outText = fs.readFileSync(ghOut, 'utf8');
  assert.match(outText, /status=fail/);
  assert.match(outText, /report-path=.+paypage-guard-report\.json/);
  if (suppliedKey) {
    assert.match(procFail.stdout, /Tier: (TEAM|AGENCY)/);
    assert.match(outText, /license-tier=(team|agency)/);
    assert.match(outText, /sarif-path=.+paypage-guard\.sarif/);
    assert.match(outText, /evidence-path=.+qsa-evidence-report\.md/);
  } else {
    assert.match(procFail.stdout, /Tier: FREE/);
    assert.match(outText, /license-tier=free/);
  }

  const sumText = fs.readFileSync(ghSum, 'utf8');
  assert.match(sumText, /PayPageGuard — PCI-DSS v4\.0\.1/);
  assert.match(sumText, /PCI-643-001/);

  // E2E Case B: Compliant checkout via compiled dist/index.js on Free Core tier (no license key)
  const procPass = spawnSync(process.execPath, [distPath], {
    cwd: path.join(examplesDir, 'compliant-checkout'),
    env: {
      ...process.env,
      GITHUB_WORKSPACE: path.join(examplesDir, 'compliant-checkout'),
      INPUT_PATHS: 'checkout.html',
      'INPUT_INVENTORY-PATH': '.pci-script-inventory.json',
      'INPUT_OUTPUT-DIR': path.join(tmp, 'artifacts-pass'),
      'INPUT_LICENSE-KEY': ''
    },
    encoding: 'utf8'
  });

  assert.equal(procPass.status, 0, `Expected exit code 0 on compliant checkout. stdout: ${procPass.stdout}`);
  assert.match(procPass.stdout, /Tier: FREE/);
  assert.match(procPass.stdout, /Score: 100\/100/);

  fs.rmSync(tmp, { recursive: true, force: true });
});

test('9. Free Core limits (>15 files) truncate gracefully while Pro scans unlimited monorepo files', async () => {
  const tmp = makeTempDir('ppg-limits-');
  const pagesDir = path.join(tmp, 'pages');
  fs.mkdirSync(pagesDir, { recursive: true });
  for (let i = 1; i <= 18; i++) {
    fs.writeFileSync(
      path.join(pagesDir, `page-${String(i).padStart(2, '0')}.html`),
      `<meta http-equiv="Content-Security-Policy" content="default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'"><script src="/app-${i}.js"></script>`,
      'utf8'
    );
  }

  const freeRes = await runPayPageGuard({
    rootDir: tmp,
    paths: 'pages',
    outputDir: path.join(tmp, 'out-free')
  });
  assert.equal(freeRes.report.staticAudit.discovery.totalDiscovered, 18);
  assert.equal(freeRes.report.staticAudit.discovery.filesScanned, 15);
  assert.equal(freeRes.report.staticAudit.discovery.truncatedFiles, 3);
  assert.match(freeRes.summaryMarkdown, /Free Core Limit Reached/);

  const { publicKeyPem, token } = makeTestKeypairAndToken({ tier: 'team', keyId: 'PPG-UNLIM-01' });
  const proRes = await runPayPageGuard({
    rootDir: tmp,
    paths: 'pages',
    outputDir: path.join(tmp, 'out-pro'),
    licenseKey: token,
    publicKeyPem
  });
  assert.equal(proRes.report.staticAudit.discovery.filesScanned, 18);
  assert.equal(proRes.report.staticAudit.discovery.truncatedFiles, 0);

  fs.rmSync(tmp, { recursive: true, force: true });
});

test('10. Hosting CSP configs (nginx.conf, _headers, next.config.mjs) + action.yml & package.json zero-dep manifest verification', async () => {
  const tmp = makeTempDir('ppg-cfg-');
  fs.writeFileSync(
    path.join(tmp, 'nginx.conf'),
    `add_header Content-Security-Policy "default-src 'self'; script-src 'self' 'unsafe-eval'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; report-to csp";\n`,
    'utf8'
  );
  fs.writeFileSync(
    path.join(tmp, '_headers'),
    `/checkout\n  Content-Security-Policy: default-src 'self'; script-src 'self' *; object-src 'none'; base-uri 'self'\n`,
    'utf8'
  );
  fs.writeFileSync(
    path.join(tmp, 'next.config.mjs'),
    `export default { async headers() { return [{ source: '/checkout', headers: [{ key: 'Content-Security-Policy', value: "default-src 'self'; script-src 'self' 'unsafe-inline'" }] }]; } };\n`,
    'utf8'
  );
  fs.writeFileSync(path.join(tmp, 'pay.html'), '<html><body>Pay</body></html>', 'utf8');

  const res = await runPayPageGuard({
    rootDir: tmp,
    paths: 'pay.html',
    outputDir: path.join(tmp, 'out')
  });
  assert.ok(res.report.cspAudit.checkedConfigs.includes('nginx.conf'));
  assert.ok(res.report.cspAudit.checkedConfigs.includes('_headers'));
  assert.ok(res.report.cspAudit.checkedConfigs.includes('next.config.mjs'));
  assert.ok(res.report.findings.some((f) => f.ruleId === 'PCI-1161-002' && f.file === 'nginx.conf'));
  assert.ok(res.report.findings.some((f) => f.ruleId === 'PCI-1161-002' && f.file === '_headers'));
  assert.ok(res.report.findings.some((f) => f.ruleId === 'PCI-1161-002' && f.file === 'next.config.mjs'));

  // Validate action.yml and package.json manifest hygiene
  const actionYml = fs.readFileSync(path.join(actionDir, 'action.yml'), 'utf8');
  assert.ok(!actionYml.includes('\t'), 'action.yml must not contain raw tab characters');
  assert.match(actionYml, /using:\s*'node24'/);
  assert.match(actionYml, /main:\s*'dist\/index\.js'/);
  assert.match(actionYml, /icon:\s*'shield'/);

  const pkg = JSON.parse(fs.readFileSync(path.join(actionDir, 'package.json'), 'utf8'));
  assert.equal(Object.keys(pkg.dependencies || {}).length, 0);
  assert.equal(Object.keys(pkg.devDependencies || {}).length, 0);

  fs.rmSync(tmp, { recursive: true, force: true });
});
