// Req 6.4.3 & 11.6.1 Content-Security-Policy & Security Header Auditor (Zero Dependencies)
import fs from 'node:fs';
import path from 'node:path';
import { RULES } from './rules.mjs';

export const SECURITY_HEADER_KEYS = [
  'content-security-policy',
  'content-security-policy-report-only',
  'strict-transport-security',
  'x-content-type-options',
  'x-frame-options',
  'referrer-policy',
  'permissions-policy'
];

/**
 * Parse a raw CSP header string into a Map<directiveName, string[]>.
 */
export function parseCsp(raw) {
  const directives = new Map();
  if (!raw || typeof raw !== 'string') return directives;
  const normalized = raw.replace(/\r?\n/g, ' ').trim();
  for (const part of normalized.split(';')) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const tokens = trimmed.split(/\s+/);
    const name = tokens[0].toLowerCase();
    const values = tokens.slice(1);
    if (!directives.has(name)) {
      directives.set(name, values);
    }
  }
  return directives;
}

/**
 * Audit a single CSP policy string against PCI-DSS v4.0.1 Req 6.4.3 & 11.6.1.
 */
export function auditCspPolicy(rawCsp, context = {}) {
  const findings = [];
  const file = context.file || context.url || 'headers';
  const line = context.line || 1;
  const isReportOnly = Boolean(context.isReportOnly);
  const directives = parseCsp(rawCsp);

  const effectiveScriptSrc =
    directives.get('script-src-elem') ||
    directives.get('script-src') ||
    directives.get('default-src') ||
    null;

  if (!effectiveScriptSrc) {
    findings.push({
      ruleId: 'PCI-1161-002',
      severity: RULES['PCI-1161-002'].severity,
      pciClause: RULES['PCI-1161-002'].pciClause,
      file,
      line,
      col: 1,
      message: 'CSP defines neither script-src nor default-src — script origins are unrestricted.',
      remediation: RULES['PCI-1161-002'].remediation
    });
  } else {
    const lowerTokens = effectiveScriptSrc.map((t) => t.toLowerCase());
    const hasStrictDynamic = lowerTokens.includes("'strict-dynamic'");
    const hasNonceOrHash = lowerTokens.some((t) =>
      /^'(nonce-[a-z0-9+/=_-]+|sha(256|384|512)-[a-z0-9+/=]+)'$/i.test(t)
    );

    const badTokens = [];
    if (lowerTokens.includes("'unsafe-inline'") && !(hasStrictDynamic && hasNonceOrHash)) {
      badTokens.push("'unsafe-inline'");
    }
    if (lowerTokens.includes("'unsafe-eval'")) {
      badTokens.push("'unsafe-eval'");
    }
    if (lowerTokens.includes('*')) {
      badTokens.push('* (wildcard)');
    }
    if (lowerTokens.includes('http:') || lowerTokens.some((t) => t.startsWith('http://'))) {
      badTokens.push('http: (insecure scheme)');
    }
    if (lowerTokens.includes('data:')) {
      badTokens.push('data:');
    }

    if (badTokens.length > 0) {
      findings.push({
        ruleId: 'PCI-1161-002',
        severity: RULES['PCI-1161-002'].severity,
        pciClause: RULES['PCI-1161-002'].pciClause,
        file,
        line,
        col: 1,
        message: `Weak CSP script-src${isReportOnly ? ' (Report-Only)' : ''}: permits ${badTokens.join(', ')}.`,
        remediation: RULES['PCI-1161-002'].remediation
      });
    }
  }

  const missingHardening = [];
  const objectSrc = directives.get('object-src');
  if (!objectSrc || !objectSrc.map((v) => v.toLowerCase()).includes("'none'")) {
    missingHardening.push("object-src 'none'");
  }
  if (!directives.has('base-uri')) {
    missingHardening.push("base-uri 'self'");
  }
  if (!context.isMetaTag && !directives.has('frame-ancestors')) {
    missingHardening.push("frame-ancestors 'none' (or 'self')");
  }
  if (!context.isMetaTag && !directives.has('report-to') && !directives.has('report-uri')) {
    missingHardening.push('report-to / report-uri (Req 11.6.1 runtime violation telemetry)');
  }

  if (missingHardening.length > 0) {
    findings.push({
      ruleId: 'PCI-1161-003',
      severity: RULES['PCI-1161-003'].severity,
      pciClause: RULES['PCI-1161-003'].pciClause,
      file,
      line,
      col: 1,
      message: `CSP missing defense-in-depth / alerting directives: ${missingHardening.join(', ')}.`,
      remediation: RULES['PCI-1161-003'].remediation
    });
  }

  return {
    directives: Object.fromEntries(directives.entries()),
    effectiveScriptSrc: effectiveScriptSrc || [],
    findings
  };
}

/**
 * Audit a normalized map of HTTP security headers (lowercase keys -> string values).
 */
export function auditSecurityHeadersMap(headersMap, context = {}) {
  const findings = [];
  const file = context.file || context.url || 'http-headers';
  const line = context.line || 1;
  const csp = headersMap['content-security-policy'] || '';
  const cspRo = headersMap['content-security-policy-report-only'] || '';

  let cspDetails = null;
  if (!csp) {
    findings.push({
      ruleId: 'PCI-1161-001',
      severity: RULES['PCI-1161-001'].severity,
      pciClause: RULES['PCI-1161-001'].pciClause,
      file,
      line,
      col: 1,
      message: cspRo
        ? 'Only Content-Security-Policy-Report-Only is set; no enforcing Content-Security-Policy header found.'
        : 'Missing Content-Security-Policy header on payment page.',
      remediation: RULES['PCI-1161-001'].remediation
    });
    if (cspRo) {
      cspDetails = auditCspPolicy(cspRo, { ...context, isReportOnly: true });
      findings.push(...cspDetails.findings);
    }
  } else {
    cspDetails = auditCspPolicy(csp, { ...context, isReportOnly: false });
    findings.push(...cspDetails.findings);
  }

  const missingHeaders = [];
  if (!headersMap['strict-transport-security']) {
    missingHeaders.push('Strict-Transport-Security');
  }
  const xcto = (headersMap['x-content-type-options'] || '').toLowerCase();
  if (xcto !== 'nosniff') {
    missingHeaders.push('X-Content-Type-Options: nosniff');
  }
  if (!headersMap['referrer-policy']) {
    missingHeaders.push('Referrer-Policy');
  }
  const hasFrameAncestors = Boolean(cspDetails?.directives?.['frame-ancestors']);
  if (!hasFrameAncestors && !headersMap['x-frame-options']) {
    missingHeaders.push('X-Frame-Options (or CSP frame-ancestors)');
  }

  if (missingHeaders.length > 0) {
    findings.push({
      ruleId: 'PCI-1161-004',
      severity: RULES['PCI-1161-004'].severity,
      pciClause: RULES['PCI-1161-004'].pciClause,
      file,
      line,
      col: 1,
      message: `Missing security-impacting HTTP headers: ${missingHeaders.join(', ')}.`,
      remediation: RULES['PCI-1161-004'].remediation
    });
  }

  return { cspDetails, findings };
}

function lineNumberAt(text, index) {
  let line = 1;
  for (let i = 0; i < index && i < text.length; i++) {
    if (text.charCodeAt(i) === 10) line++;
  }
  return line;
}

/**
 * Scan workspace hosting configs (vercel.json, netlify.toml, _headers, nginx.conf, next.config.*)
 * and extracted <meta http-equiv="Content-Security-Policy"> tags.
 */
export function scanStaticCspConfigs(rootDir, metaCspEntries = []) {
  const discoveredPolicies = [];
  const findings = [];
  const checkedConfigs = [];

  for (const meta of metaCspEntries) {
    discoveredPolicies.push({
      source: meta.file,
      line: meta.line,
      kind: 'meta-csp',
      policy: meta.content
    });
    const res = auditCspPolicy(meta.content, {
      file: meta.file,
      line: meta.line,
      isMetaTag: true
    });
    findings.push(...res.findings);
  }

  const candidateFiles = [
    'vercel.json',
    'netlify.toml',
    '_headers',
    'public/_headers',
    'nginx.conf',
    'next.config.js',
    'next.config.mjs',
    'next.config.ts'
  ];

  for (const rel of candidateFiles) {
    const abs = path.join(rootDir, rel);
    if (!fs.existsSync(abs) || !fs.statSync(abs).isFile()) continue;
    checkedConfigs.push(rel);
    let raw = '';
    try {
      raw = fs.readFileSync(abs, 'utf8');
    } catch {
      continue;
    }

    if (rel === 'vercel.json') {
      try {
        const parsed = JSON.parse(raw);
        for (const rule of parsed.headers || []) {
          const map = {};
          for (const h of rule.headers || []) {
            if (h && h.key && typeof h.value === 'string') {
              map[h.key.toLowerCase()] = h.value;
            }
          }
          if (Object.keys(map).some((k) => SECURITY_HEADER_KEYS.includes(k))) {
            if (map['content-security-policy']) {
              discoveredPolicies.push({
                source: rel,
                line: 1,
                kind: 'vercel-headers',
                policy: map['content-security-policy']
              });
            }
            const res = auditSecurityHeadersMap(map, { file: rel, line: 1 });
            findings.push(...res.findings);
          }
        }
      } catch {
        // Ignore non-JSON comments in malformed vercel.json
      }
      continue;
    }

    // Generic CSP header extraction across _headers, netlify.toml, nginx.conf, next.config.*
    // Uses matched quote delimiters so inner CSP single quotes like 'self' or 'unsafe-inline' are preserved.
    const regexes = [
      /add_header\s+Content-Security-Policy\s+"([^"]+)"/gi,
      /add_header\s+Content-Security-Policy\s+'([^']+)'/gi,
      /key\s*:\s*['"]Content-Security-Policy['"][\s\S]{0,160}?value\s*:\s*"([^"]+)"/gi,
      /key\s*:\s*['"]Content-Security-Policy['"][\s\S]{0,160}?value\s*:\s*`([^`]+)`/gi,
      /Content-Security-Policy["']?\s*[:=]\s*"([^"]+)"/gi,
      /^\s*Content-Security-Policy\s*:\s*([^\r\n]+)$/gim
    ];
    const seenAt = new Set();
    for (const re of regexes) {
      let m;
      while ((m = re.exec(raw)) !== null) {
        let policy = m[1].trim();
        if (policy.startsWith('"') && policy.endsWith('"')) {
          policy = policy.slice(1, -1).trim();
        }
        if (!policy || policy.length < 8) continue;
        const ln = lineNumberAt(raw, m.index);
        const dedupKey = `${rel}:${ln}`;
        if (seenAt.has(dedupKey)) continue;
        seenAt.add(dedupKey);
        discoveredPolicies.push({
          source: rel,
          line: ln,
          kind: 'config-header',
          policy
        });
        const res = auditCspPolicy(policy, { file: rel, line: ln, isMetaTag: false });
        findings.push(...res.findings);
      }
    }
  }

  return {
    checkedConfigs,
    discoveredPolicies,
    findings
  };
}
