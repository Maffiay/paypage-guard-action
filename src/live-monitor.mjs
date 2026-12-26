// Req 11.6.1 Live Payment-Page HTTP Header & Script Cryptographic Tamper Monitor (Zero Dependencies)
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { RULES } from './rules.mjs';
import { SECURITY_HEADER_KEYS, auditSecurityHeadersMap } from './csp.mjs';
import { extractFromSource, sha384Sri } from './scanner.mjs';
import { FREE_LIMITS } from './license.mjs';

const BLOCKED_HOSTS = new Set([
  '169.254.169.254',
  'metadata.google.internal',
  'metadata.goog',
  '100.100.100.200'
]);

const MAX_BODY_BYTES = 2 * 1024 * 1024; // 2 MB cap per fetched page or script

export function validateTargetUrl(rawUrl, options = {}) {
  let parsed;
  try {
    parsed = new URL(String(rawUrl).trim());
  } catch {
    throw new Error(`Invalid URL: "${rawUrl}"`);
  }

  const host = parsed.hostname.toLowerCase();
  if (BLOCKED_HOSTS.has(host)) {
    throw new Error(`Blocked metadata host for SSRF protection: ${host}`);
  }

  const isLocal = host === '127.0.0.1' || host === 'localhost' || host === '::1';
  if (parsed.protocol !== 'https:') {
    if (parsed.protocol === 'http:' && isLocal && options.allowInsecureLocalhost) {
      return parsed;
    }
    throw new Error(`Refusing non-HTTPS payment URL "${rawUrl}" (use https://, or allow-insecure-localhost for CI local mock).`);
  }

  return parsed;
}

async function fetchTextCapped(urlStr, timeoutMs = 10000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(urlStr, {
      method: 'GET',
      redirect: 'follow',
      signal: controller.signal,
      headers: {
        'User-Agent': 'PayPageGuard/1.0 (+https://github.com/Maffiay/paypage-guard-action)',
        'Accept': 'text/html,application/javascript,*/*;q=0.8'
      }
    });
    const buf = Buffer.from(await res.arrayBuffer());
    if (buf.length > MAX_BODY_BYTES) {
      throw new Error(`Response exceeded ${MAX_BODY_BYTES} byte safety cap for ${urlStr}`);
    }
    const headers = {};
    for (const key of SECURITY_HEADER_KEYS) {
      const val = res.headers.get(key);
      if (val !== null) headers[key] = val.trim();
    }
    return {
      status: res.status,
      finalUrl: res.url || urlStr,
      headers,
      body: buf.toString('utf8')
    };
  } finally {
    clearTimeout(timer);
  }
}

export function hashCanonicalHeaders(headersMap) {
  const canonical = Object.keys(headersMap)
    .sort()
    .map((k) => `${k}:${headersMap[k]}`)
    .join('\n');
  return sha384Sri(canonical);
}

/**
 * Snapshot a live payment page URL: security headers + script inventory + optional external script SHA-384 hashes.
 */
export async function snapshotLiveUrl(rawUrl, options = {}) {
  const parsed = validateTargetUrl(rawUrl, options);
  const timeoutMs = options.timeoutMs || 10000;
  const hashExternalScripts = Boolean(options.hashExternalScripts);

  const pageRes = await fetchTextCapped(parsed.toString(), timeoutMs);
  const extracted = extractFromSource(pageRes.body, parsed.toString());

  const scripts = [];
  for (const s of extracted.scripts) {
    const rec = {
      kind: s.kind,
      src: s.src || null,
      integrity: s.integrity || null,
      crossorigin: s.crossorigin || null,
      inlineHash: s.inlineHash || null,
      liveBodySha384: null,
      fetchError: null
    };

    if (hashExternalScripts && s.src) {
      try {
        const resolved = new URL(s.src, pageRes.finalUrl);
        validateTargetUrl(resolved.toString(), options);
        const scriptRes = await fetchTextCapped(resolved.toString(), timeoutMs);
        if (scriptRes.status >= 200 && scriptRes.status < 400) {
          rec.liveBodySha384 = sha384Sri(scriptRes.body);
        } else {
          rec.fetchError = `HTTP ${scriptRes.status}`;
        }
      } catch (err) {
        rec.fetchError = err.message;
      }
    }

    scripts.push(rec);
  }

  const headersSha384 = hashCanonicalHeaders(pageRes.headers);
  const scriptFingerprints = scripts.map((s) => ({
    key: s.kind === 'inline' ? `inline:${s.inlineHash}` : `src:${s.src}`,
    kind: s.kind,
    src: s.src,
    integrity: s.integrity,
    sha384: s.kind === 'inline' ? s.inlineHash : (s.liveBodySha384 || s.integrity || null)
  }));

  return {
    url: parsed.toString(),
    finalUrl: pageRes.finalUrl,
    httpStatus: pageRes.status,
    capturedAt: new Date().toISOString(),
    headers: pageRes.headers,
    headersSha384,
    scripts: scriptFingerprints
  };
}

/**
 * Diff a live URL snapshot against a saved baseline entry from .pci-baseline.lock.json.
 */
export function diffAgainstBaseline(snapshot, baselineEntry) {
  const findings = [];
  const diffs = {
    headerChanges: [],
    scriptChanges: []
  };

  if (!baselineEntry) return { findings, diffs, hasDrift: false };

  // 1. Compare security-impacting HTTP headers (Req 11.6.1)
  const allHeaderKeys = new Set([
    ...Object.keys(baselineEntry.headers || {}),
    ...Object.keys(snapshot.headers || {})
  ]);

  for (const key of [...allHeaderKeys].sort()) {
    const before = (baselineEntry.headers || {})[key] ?? null;
    const after = (snapshot.headers || {})[key] ?? null;
    if (before !== after) {
      diffs.headerChanges.push({ header: key, before, after });
      findings.push({
        ruleId: 'PCI-1161-005',
        severity: RULES['PCI-1161-005'].severity,
        pciClause: RULES['PCI-1161-005'].pciClause,
        file: snapshot.url,
        line: 1,
        col: 1,
        message: `HTTP header "${key}" changed on live payment page! Before: ${before ?? '<absent>'} -> After: ${after ?? '<removed>'}.`,
        remediation: RULES['PCI-1161-005'].remediation
      });
    }
  }

  // 2. Compare scripts (added, removed, or SHA-384 tampered)
  const baseByKey = new Map();
  for (const s of baselineEntry.scripts || []) {
    baseByKey.set(s.key, s);
  }
  const liveByKey = new Map();
  for (const s of snapshot.scripts || []) {
    liveByKey.set(s.key, s);
  }

  for (const [key, liveScript] of liveByKey.entries()) {
    const baseScript = baseByKey.get(key);
    if (!baseScript) {
      diffs.scriptChanges.push({ change: 'added', key, after: liveScript });
      findings.push({
        ruleId: 'PCI-1161-006',
        severity: RULES['PCI-1161-006'].severity,
        pciClause: RULES['PCI-1161-006'].pciClause,
        file: snapshot.url,
        line: 1,
        col: 1,
        message: `Unauthorized new script detected on live payment page: ${key}`,
        remediation: RULES['PCI-1161-006'].remediation
      });
    } else if (baseScript.sha384 && liveScript.sha384 && baseScript.sha384 !== liveScript.sha384) {
      diffs.scriptChanges.push({
        change: 'tampered',
        key,
        beforeSha384: baseScript.sha384,
        afterSha384: liveScript.sha384
      });
      findings.push({
        ruleId: 'PCI-1161-006',
        severity: RULES['PCI-1161-006'].severity,
        pciClause: RULES['PCI-1161-006'].pciClause,
        file: snapshot.url,
        line: 1,
        col: 1,
        message: `Script payload SHA-384 TAMPER DETECTED for ${key}! Baseline: ${baseScript.sha384} -> Live: ${liveScript.sha384}`,
        remediation: RULES['PCI-1161-006'].remediation
      });
    }
  }

  for (const [key, baseScript] of baseByKey.entries()) {
    if (!liveByKey.has(key)) {
      diffs.scriptChanges.push({ change: 'removed', key, before: baseScript });
      findings.push({
        ruleId: 'PCI-1161-006',
        severity: 'high',
        pciClause: RULES['PCI-1161-006'].pciClause,
        file: snapshot.url,
        line: 1,
        col: 1,
        message: `Expected payment-page script disappeared compared to baseline: ${key}`,
        remediation: RULES['PCI-1161-006'].remediation
      });
    }
  }

  return {
    findings,
    diffs,
    hasDrift: diffs.headerChanges.length > 0 || diffs.scriptChanges.length > 0
  };
}

/**
 * Run Req 11.6.1 live payment-page monitoring across target URLs.
 */
export async function runLiveMonitor(options) {
  const {
    rootDir,
    targetUrls = [],
    baselinePath = '.pci-baseline.lock.json',
    updateBaseline = false,
    hashExternalScripts = true,
    allowInsecureLocalhost = false,
    isPro = false,
    timeoutMs = 10000
  } = options;

  const cleanUrls = (Array.isArray(targetUrls) ? targetUrls : String(targetUrls).split(/[\r\n,]+/))
    .map((u) => u.trim())
    .filter(Boolean);

  if (cleanUrls.length === 0) {
    return { enabled: false, snapshots: [], findings: [], tamperDetected: false, skippedUrls: 0, baselineDiffEnabled: false };
  }

  const maxUrls = isPro ? Infinity : FREE_LIMITS.maxLiveUrls;
  const activeUrls = cleanUrls.slice(0, maxUrls);
  const skippedUrls = Math.max(0, cleanUrls.length - activeUrls.length);

  const absBaseline = path.isAbsolute(baselinePath) ? baselinePath : path.resolve(rootDir, baselinePath);
  let baselineDoc = null;
  if (isPro && fs.existsSync(absBaseline)) {
    try {
      baselineDoc = JSON.parse(fs.readFileSync(absBaseline, 'utf8'));
    } catch {
      baselineDoc = null;
    }
  }

  const snapshots = [];
  const findings = [];
  const driftDetails = [];
  let tamperDetected = false;

  for (const url of activeUrls) {
    try {
      const snap = await snapshotLiveUrl(url, {
        allowInsecureLocalhost,
        hashExternalScripts: isPro && hashExternalScripts,
        timeoutMs
      });
      snapshots.push(snap);

      // Always audit live HTTP security headers & CSP (both Free preview & Pro)
      const headerAudit = auditSecurityHeadersMap(snap.headers, { url: snap.url, line: 1 });
      findings.push(...headerAudit.findings);

      // Pro Req 11.6.1 Cryptographic Baseline Tamper Diff
      if (isPro && baselineDoc && baselineDoc.targets && baselineDoc.targets[snap.url]) {
        const diffRes = diffAgainstBaseline(snap, baselineDoc.targets[snap.url]);
        if (diffRes.hasDrift) {
          tamperDetected = true;
          driftDetails.push({ url: snap.url, ...diffRes.diffs });
        }
        findings.push(...diffRes.findings);
      }
    } catch (err) {
      findings.push({
        ruleId: 'PCI-1161-005',
        severity: 'high',
        pciClause: RULES['PCI-1161-005'].pciClause,
        file: url,
        line: 1,
        col: 1,
        message: `Live Req 11.6.1 check failed to fetch "${url}": ${err.message}`,
        remediation: 'Verify payment URL reachability and HTTPS certificate.'
      });
    }
  }

  let writtenBaselinePath = null;
  if (isPro && updateBaseline && snapshots.length > 0) {
    const newBaseline = {
      schema: 'paypage-guard/baseline/v1',
      pciStandard: 'PCI-DSS v4.0.1 Req 11.6.1',
      updatedAt: new Date().toISOString(),
      targets: {}
    };
    for (const s of snapshots) {
      newBaseline.targets[s.url] = {
        url: s.url,
        headersSha384: s.headersSha384,
        headers: s.headers,
        scripts: s.scripts
      };
    }
    fs.mkdirSync(path.dirname(absBaseline), { recursive: true });
    fs.writeFileSync(absBaseline, JSON.stringify(newBaseline, null, 2) + '\n', 'utf8');
    writtenBaselinePath = absBaseline;
  }

  return {
    enabled: true,
    baselineDiffEnabled: Boolean(isPro && baselineDoc),
    baselinePath: absBaseline,
    writtenBaselinePath,
    snapshots,
    driftDetails,
    tamperDetected,
    skippedUrls,
    findings
  };
}
