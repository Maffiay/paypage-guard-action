'use strict';
// PayPageGuard v1.0.0 — Compiled Zero-Dependency Single-File Node 24 GitHub Action Bundle
// Built deterministically by scripts/build-dist.mjs (0 external npm packages)
const __IS_DIRECT_EXEC__ = (require.main === module);
const __moduleFactories = Object.create(null);
const __moduleCache = Object.create(null);
function __req(id) {
  if (__moduleCache[id]) return __moduleCache[id].exports;
  const factory = __moduleFactories[id];
  if (!factory) throw new Error('Unknown bundled module: ' + id);
  const mod = { exports: {} };
  __moduleCache[id] = mod;
  factory(mod.exports, mod, __req);
  return mod.exports;
}

// ===== MODULE ./rules.mjs =====
__moduleFactories['./rules.mjs'] = function(exports, module, __req) {
// PayPageGuard PCI-DSS v4.0.1 Rule Catalog (Zero Dependencies)

const RULES = {
  'PCI-643-001': {
    id: 'PCI-643-001',
    title: 'Unauthorized payment-page script not in inventory',
    severity: 'critical',
    pciClause: 'PCI-DSS v4.0.1 Req 6.4.3 (Authorization & Inventory)',
    cwe: 'CWE-829',
    description:
      'Every script loaded and executed on a payment page must be explicitly authorized and tracked in the written script inventory.',
    remediation:
      'Add this script to .pci-script-inventory.json with owner, business_justification, authorized_by, authorized_date, and integrity_method, or remove the unauthorized script tag.'
  },
  'PCI-643-002': {
    id: 'PCI-643-002',
    title: 'External script missing valid Subresource Integrity (SRI) hash',
    severity: 'high',
    pciClause: 'PCI-DSS v4.0.1 Req 6.4.3 (Script Integrity Assurance)',
    cwe: 'CWE-353',
    description:
      'External scripts loaded from third-party origins must assure integrity via SRI (sha256-/sha384-/sha512-) unless explicitly documented as a dynamic PSP loader protected by strict CSP.',
    remediation:
      'Add integrity="sha384-..." and crossorigin="anonymous" to the <script> tag, or for dynamic PSP loaders (e.g. js.stripe.com/v3/) document integrity_method="csp" in .pci-script-inventory.json alongside a strict CSP.'
  },
  'PCI-643-003': {
    id: 'PCI-643-003',
    title: 'External script with SRI missing crossorigin attribute',
    severity: 'medium',
    pciClause: 'PCI-DSS v4.0.1 Req 6.4.3 (SRI Enforcement)',
    cwe: 'CWE-353',
    description:
      'Browsers require crossorigin="anonymous" (or "use-credentials") on cross-origin <script> elements for SRI verification to function properly.',
    remediation: 'Add crossorigin="anonymous" to the external <script> element.'
  },
  'PCI-643-004': {
    id: 'PCI-643-004',
    title: 'Insecure HTTP or protocol-relative script source on payment page',
    severity: 'critical',
    pciClause: 'PCI-DSS v4.0.1 Req 6.4.3 & Req 4.2.1 (Transport Integrity)',
    cwe: 'CWE-319',
    description:
      'Loading scripts over plaintext http:// or protocol-relative // URLs exposes payment pages to active MITM script injection.',
    remediation: 'Switch the script src attribute to an explicit https:// origin.'
  },
  'PCI-643-005': {
    id: 'PCI-643-005',
    title: 'Unpinned or floating CDN script version (@latest / unversioned)',
    severity: 'high',
    pciClause: 'PCI-DSS v4.0.1 Req 6.4.3 (Supply-Chain Change Control)',
    cwe: 'CWE-829',
    description:
      'Floating CDN URLs (e.g. @latest, major-only tags on unpkg/jsdelivr) silently pull unreviewed upstream code changes into payment pages.',
    remediation:
      'Pin the script to an immutable exact version URL (e.g. @1.2.3) with a matching SHA-384 SRI hash, or self-host the verified bundle.'
  },
  'PCI-643-006': {
    id: 'PCI-643-006',
    title: 'Unauthorized inline <script> block on payment page',
    severity: 'high',
    pciClause: 'PCI-DSS v4.0.1 Req 6.4.3 (Inline Script Control)',
    cwe: 'CWE-79',
    description:
      'Executable inline <script> blocks bypass external origin allowlists unless explicitly authorized by exact SHA-384 hash and paired with CSP nonces or hashes.',
    remediation:
      'Move inline logic to a versioned external bundle, or authorize the reported sha384-... hash in .pci-script-inventory.json and include it in CSP script-src.'
  },
  'PCI-643-007': {
    id: 'PCI-643-007',
    title: 'Dynamic script loader or unsafe code-execution sink detected',
    severity: 'high',
    pciClause: 'PCI-DSS v4.0.1 Req 6.4.3 (Prevent Unauthorized Script Execution)',
    cwe: 'CWE-95',
    description:
      'Runtime script injectors (document.createElement("script"), eval(), new Function(), document.write("<script")) can load uninventoried code at runtime.',
    remediation:
      'Remove dynamic code execution on payment routes, or refactor to declarative, authorized, CSP-restricted scripts.'
  },
  'PCI-643-008': {
    id: 'PCI-643-008',
    title: 'Incomplete or expired script inventory authorization record',
    severity: 'medium',
    pciClause: 'PCI-DSS v4.0.1 Req 6.4.3 (Written Justification & Review)',
    cwe: 'CWE-1059',
    description:
      'Inventory entries must include substantive business_justification, owner, authorized_by, authorized_date, and a non-expired review_due_date.',
    remediation:
      'Complete all required QSA metadata fields in .pci-script-inventory.json and re-approve any expired review_due_date.'
  },
  'PCI-1161-001': {
    id: 'PCI-1161-001',
    title: 'Missing Content-Security-Policy (CSP) configuration',
    severity: 'critical',
    pciClause: 'PCI-DSS v4.0.1 Req 6.4.3 & Req 11.6.1 (HTTP Header Protection)',
    cwe: 'CWE-693',
    description:
      'No Content-Security-Policy header or <meta> policy was found in payment templates, hosting configs, or live HTTP responses.',
    remediation:
      'Configure a strict Content-Security-Policy header restricting script-src, object-src \'none\', base-uri \'self\', frame-ancestors, and report-to/report-uri.'
  },
  'PCI-1161-002': {
    id: 'PCI-1161-002',
    title: 'Weak Content-Security-Policy script-src directive',
    severity: 'high',
    pciClause: 'PCI-DSS v4.0.1 Req 6.4.3 & Req 11.6.1 (Script Execution Control)',
    cwe: 'CWE-693',
    description:
      'CSP script-src permits unsafe-inline (without strict-dynamic + nonce/hash), unsafe-eval, wildcard *, http:, or data: schemes.',
    remediation:
      'Remove \'unsafe-inline\', \'unsafe-eval\', wildcard *, http:, and data: from script-src / default-src and list only authorized HTTPS script origins or nonces/hashes.'
  },
  'PCI-1161-003': {
    id: 'PCI-1161-003',
    title: 'CSP missing hardening or violation reporting directives',
    severity: 'medium',
    pciClause: 'PCI-DSS v4.0.1 Req 11.6.1 (Alerting & Defense-in-Depth)',
    cwe: 'CWE-693',
    description:
      'CSP lacks object-src \'none\', base-uri \'self\', frame-ancestors, or a violation reporting endpoint (report-to / report-uri) recommended for runtime alerting.',
    remediation:
      'Add object-src \'none\', base-uri \'self\', frame-ancestors \'none\' (or \'self\'), and a report-to / report-uri directive to capture runtime script violations.'
  },
  'PCI-1161-004': {
    id: 'PCI-1161-004',
    title: 'Missing security-impacting HTTP response header',
    severity: 'medium',
    pciClause: 'PCI-DSS v4.0.1 Req 11.6.1 (Security-Impacting HTTP Headers)',
    cwe: 'CWE-693',
    description:
      'Payment page configuration or HTTP response omits required security headers (Strict-Transport-Security, X-Content-Type-Options: nosniff, Referrer-Policy).',
    remediation:
      'Set Strict-Transport-Security, X-Content-Type-Options: nosniff, and Referrer-Policy: strict-origin-when-cross-origin on all payment responses.'
  },
  'PCI-1161-005': {
    id: 'PCI-1161-005',
    title: 'Unauthorized HTTP security header drift detected (Live Tamper)',
    severity: 'critical',
    pciClause: 'PCI-DSS v4.0.1 Req 11.6.1 (Weekly Tamper Detection — Headers)',
    cwe: 'CWE-345',
    description:
      'Security-impacting HTTP response headers on a live payment page changed compared to the approved .pci-baseline.lock.json cryptographic baseline.',
    remediation:
      'Investigate immediately for unauthorized CDN/WAF/origin tampering. If the header change was authorized via change control, regenerate .pci-baseline.lock.json via a reviewed PR.'
  },
  'PCI-1161-006': {
    id: 'PCI-1161-006',
    title: 'Unauthorized payment-page script tamper or hash drift detected',
    severity: 'critical',
    pciClause: 'PCI-DSS v4.0.1 Req 11.6.1 (Weekly Tamper Detection — Scripts)',
    cwe: 'CWE-345',
    description:
      'A script on the live payment page was added, removed, or modified (SHA-384 digest mismatch) compared to the approved .pci-baseline.lock.json baseline.',
    remediation:
      'Treat as a potential client-side skimming (Magecart) incident until verified. Confirm whether a legitimate deployment occurred; if authorized, update .pci-baseline.lock.json via reviewed PR.'
  }
};

const SEVERITY_ORDER = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1
};

const KNOWN_DYNAMIC_PSP_PATTERNS = [
  { name: 'Stripe.js', pattern: /^https:\/\/js\.stripe\.com\/v3\/?/i },
  { name: 'PayPal JS SDK', pattern: /^https:\/\/(www\.)?paypal\.com\/sdk\/js/i },
  { name: 'Braintree Web SDK', pattern: /^https:\/\/js\.braintreegateway\.com\//i },
  { name: 'Adyen Checkout', pattern: /^https:\/\/checkoutshopper-[a-z0-9-]+\.adyen\.com\//i },
  { name: 'Square Web Payments', pattern: /^https:\/\/(sandbox\.)?web\.squarecdn\.com\//i },
  { name: 'Checkout.com Frames', pattern: /^https:\/\/cdn\.checkout\.com\//i },
  { name: 'Authorize.Net Accept.js', pattern: /^https:\/\/(jstest|js)\.authorize\.net\//i },
  { name: 'Klarna Payments', pattern: /^https:\/\/x\.klarnacdn\.net\//i },
  { name: 'Worldpay Access', pattern: /^https:\/\/try\.access\.worldpay\.com\/|^https:\/\/access\.worldpay\.com\//i },
  { name: 'Shopify Checkout', pattern: /^https:\/\/cdn\.shopify\.com\/shopifycloud\//i }
];

function matchKnownPspLoader(src) {
  if (!src || typeof src !== 'string') return null;
  for (const item of KNOWN_DYNAMIC_PSP_PATTERNS) {
    if (item.pattern.test(src.trim())) return item.name;
  }
  return null;
}

function severityMeetsThreshold(severity, threshold) {
  const s = SEVERITY_ORDER[String(severity || 'low').toLowerCase()] || 0;
  const t = SEVERITY_ORDER[String(threshold || 'high').toLowerCase()] || 3;
  return s >= t;
}

exports.matchKnownPspLoader = matchKnownPspLoader;
exports.severityMeetsThreshold = severityMeetsThreshold;
exports.RULES = RULES;
exports.SEVERITY_ORDER = SEVERITY_ORDER;
exports.KNOWN_DYNAMIC_PSP_PATTERNS = KNOWN_DYNAMIC_PSP_PATTERNS;

};

// ===== MODULE ./license.mjs =====
__moduleFactories['./license.mjs'] = function(exports, module, __req) {
// Air-Gapped ES256 (ECDSA P-256) Offline Pro License Verifier
// Zero outbound network calls, zero telemetry — SOC2 & PCI-DSS safe.
const crypto = require('node:crypto');
const PRODUCT_ID = 'paypage-guard';
const TOKEN_PREFIX = 'PPGPRO-1.';

// Replaced deterministically by scripts/generate-pro-keys.mjs (PUBLIC KEY ONLY — safe for public repo)
const EMBEDDED_PUBLIC_KEY_PEM = `-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEzP/zn997NIHncCd0AHH1jo3eRBKO
lL+2qjlAzq7s8j4odvSbhs5XLvzS3XYlaKC5qG3GeyxNr6HTfNu5KVsFjg==
-----END PUBLIC KEY-----`;

const FREE_LIMITS = {
  maxFiles: 15,
  maxScripts: 25,
  maxLiveUrls: 1
};

function base64UrlToBuffer(str) {
  if (typeof str !== 'string' || !/^[A-Za-z0-9_-]+$/.test(str)) {
    throw new Error('Invalid base64url encoding');
  }
  const padLen = (4 - (str.length % 4)) % 4;
  const base64 = str.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat(padLen);
  return Buffer.from(base64, 'base64');
}

/**
 * Verify an offline ES256 PayPageGuard Pro license token.
 * Token format: PPGPRO-1.<base64url-json-payload>.<base64url-ieee-p1363-sig>
 */
function verifyLicenseKey(token, options = {}) {
  const publicKeyPem = options.publicKeyPem || EMBEDDED_PUBLIC_KEY_PEM;
  const repoOwner = (options.repoOwner || process.env.GITHUB_REPOSITORY_OWNER || '').toLowerCase();
  const now = options.now instanceof Date ? options.now : new Date();

  if (!token || typeof token !== 'string' || !token.trim()) {
    return {
      valid: false,
      tier: 'free',
      isPro: false,
      keyId: null,
      org: null,
      reason: 'No Pro license key provided — running Free Core tier.'
    };
  }

  const trimmed = token.trim();
  if (!trimmed.startsWith(TOKEN_PREFIX)) {
    return {
      valid: false,
      tier: 'free',
      isPro: false,
      keyId: null,
      org: null,
      reason: 'Malformed license prefix (expected PPGPRO-1.<payload>.<signature>). Falling back to Free Core tier.'
    };
  }

  const body = trimmed.slice(TOKEN_PREFIX.length);
  const parts = body.split('.');
  if (parts.length !== 2) {
    return {
      valid: false,
      tier: 'free',
      isPro: false,
      keyId: null,
      org: null,
      reason: 'Malformed license structure. Falling back to Free Core tier.'
    };
  }

  const [payloadB64, sigB64] = parts;
  let payloadBuf;
  let sigBuf;
  try {
    payloadBuf = base64UrlToBuffer(payloadB64);
    sigBuf = base64UrlToBuffer(sigB64);
  } catch {
    return {
      valid: false,
      tier: 'free',
      isPro: false,
      keyId: null,
      org: null,
      reason: 'Invalid base64url license token. Falling back to Free Core tier.'
    };
  }

  if (!publicKeyPem.includes('BEGIN PUBLIC KEY') || publicKeyPem.length < 100) {
    return {
      valid: false,
      tier: 'free',
      isPro: false,
      keyId: null,
      org: null,
      reason: 'Public verification key not configured in build.'
    };
  }

  let verified = false;
  try {
    const signingInput = Buffer.from(`${TOKEN_PREFIX}${payloadB64}`, 'utf8');
    verified = crypto.verify(
      'sha256',
      signingInput,
      { key: publicKeyPem, dsaEncoding: 'ieee-p1363' },
      sigBuf
    );
  } catch {
    verified = false;
  }

  if (!verified) {
    return {
      valid: false,
      tier: 'free',
      isPro: false,
      keyId: null,
      org: null,
      reason: 'Cryptographic ES256 signature verification failed. Falling back to Free Core tier.'
    };
  }

  let payload;
  try {
    payload = JSON.parse(payloadBuf.toString('utf8'));
  } catch {
    return {
      valid: false,
      tier: 'free',
      isPro: false,
      keyId: null,
      org: null,
      reason: 'License payload JSON corrupted. Falling back to Free Core tier.'
    };
  }

  if (payload.product !== PRODUCT_ID) {
    return {
      valid: false,
      tier: 'free',
      isPro: false,
      keyId: payload.keyId || null,
      org: null,
      reason: `License product mismatch (${payload.product || 'unknown'}). Falling back to Free Core tier.`
    };
  }

  if (!['team', 'agency', 'pro'].includes(String(payload.tier || '').toLowerCase())) {
    return {
      valid: false,
      tier: 'free',
      isPro: false,
      keyId: payload.keyId || null,
      org: null,
      reason: 'Unsupported license tier. Falling back to Free Core tier.'
    };
  }

  if (payload.expiresAt) {
    const exp = new Date(payload.expiresAt);
    if (Number.isNaN(exp.getTime()) || now > exp) {
      return {
        valid: false,
        tier: 'free',
        isPro: false,
        keyId: payload.keyId || null,
        org: payload.org || null,
        reason: `License ${payload.keyId || ''} expired on ${payload.expiresAt}. Falling back to Free Core tier.`
      };
    }
  }

  if (payload.org && payload.org !== '*' && repoOwner) {
    const allowedOrgs = Array.isArray(payload.org)
      ? payload.org.map((o) => String(o).toLowerCase())
      : [String(payload.org).toLowerCase()];
    if (!allowedOrgs.includes(repoOwner)) {
      return {
        valid: false,
        tier: 'free',
        isPro: false,
        keyId: payload.keyId || null,
        org: payload.org,
        reason: `License ${payload.keyId || ''} is scoped to org "${allowedOrgs.join(', ')}", not "${repoOwner}".`
      };
    }
  }

  return {
    valid: true,
    tier: String(payload.tier).toLowerCase(),
    isPro: true,
    keyId: payload.keyId || 'PRO',
    org: payload.org || '*',
    issuedAt: payload.issuedAt || null,
    expiresAt: payload.expiresAt || null,
    reason: `Verified offline ES256 Pro license (${payload.tier}, keyId=${payload.keyId || 'PRO'}).`
  };
}

exports.verifyLicenseKey = verifyLicenseKey;
exports.PRODUCT_ID = PRODUCT_ID;
exports.TOKEN_PREFIX = TOKEN_PREFIX;
exports.EMBEDDED_PUBLIC_KEY_PEM = EMBEDDED_PUBLIC_KEY_PEM;
exports.FREE_LIMITS = FREE_LIMITS;

};

// ===== MODULE ./csp.mjs =====
__moduleFactories['./csp.mjs'] = function(exports, module, __req) {
// Req 6.4.3 & 11.6.1 Content-Security-Policy & Security Header Auditor (Zero Dependencies)
const fs = require('node:fs');
const path = require('node:path');
const { RULES } = __req('./rules.mjs');
const SECURITY_HEADER_KEYS = [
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
function parseCsp(raw) {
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
function auditCspPolicy(rawCsp, context = {}) {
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
function auditSecurityHeadersMap(headersMap, context = {}) {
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
function scanStaticCspConfigs(rootDir, metaCspEntries = []) {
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

exports.parseCsp = parseCsp;
exports.auditCspPolicy = auditCspPolicy;
exports.auditSecurityHeadersMap = auditSecurityHeadersMap;
exports.scanStaticCspConfigs = scanStaticCspConfigs;
exports.SECURITY_HEADER_KEYS = SECURITY_HEADER_KEYS;

};

// ===== MODULE ./scanner.mjs =====
__moduleFactories['./scanner.mjs'] = function(exports, module, __req) {
// Req 6.4.3 Static Payment-Page Script Inventory, Authorization & SRI Scanner (Zero Dependencies)
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { RULES, matchKnownPspLoader } = __req('./rules.mjs');
const { FREE_LIMITS } = __req('./license.mjs');
const SUPPORTED_EXTENSIONS = new Set([
  '.html', '.htm', '.jsx', '.tsx', '.vue', '.svelte', '.astro',
  '.php', '.liquid', '.ejs', '.hbs', '.njk', '.jinja', '.jinja2',
  '.erb', '.cshtml', '.js', '.ts', '.mjs'
]);

const IGNORED_DIRS = new Set([
  'node_modules', '.git', '.next', 'coverage', 'vendor', '.turbo', '.cache', '__pycache__'
]);

const FLOATING_CDN_PATTERNS = [
  /@latest(\/|$)/i,
  /^https?:\/\/unpkg\.com\/[^@/?#]+(\/|$)/i,
  /^https?:\/\/cdn\.jsdelivr\.net\/npm\/[^@/?#]+(\/|$)/i,
  /^https?:\/\/cdn\.jsdelivr\.net\/npm\/[^/?#]+@\d+(\/|$)/i,
  /^https?:\/\/unpkg\.com\/[^/?#]+@\d+(\/|$)/i
];

const DATA_SCRIPT_TYPES = new Set([
  'application/json',
  'application/ld+json',
  'application/manifest+json',
  'text/template',
  'text/x-template',
  'importmap'
]);

function sha384Sri(content) {
  const hash = crypto.createHash('sha384').update(String(content), 'utf8').digest('base64');
  return `sha384-${hash}`;
}

function isValidSriHash(integrity) {
  if (!integrity || typeof integrity !== 'string') return false;
  const tokens = integrity.trim().split(/\s+/).filter(Boolean);
  if (tokens.length === 0) return false;
  return tokens.every((tok) => /^(sha256|sha384|sha512)-[A-Za-z0-9+/]{32,}={0,2}$/.test(tok));
}

function isFloatingCdnUrl(src) {
  if (!src || typeof src !== 'string') return false;
  return FLOATING_CDN_PATTERNS.some((re) => re.test(src.trim()));
}

function maskHtmlCommentsPreservingLines(raw) {
  return raw.replace(/<!--[\s\S]*?-->/g, (match) => match.replace(/[^\n]/g, ' '));
}

function getLineCol(text, index) {
  let line = 1;
  let lastNl = -1;
  for (let i = 0; i < index && i < text.length; i++) {
    if (text.charCodeAt(i) === 10) {
      line++;
      lastNl = i;
    }
  }
  return { line, col: index - lastNl };
}

function parseAttributes(attrString) {
  const attrs = {};
  if (!attrString) return attrs;
  // Matches HTML attrs (name="val", name='val', name=val, boolean name) and JSX props (name={"val"})
  const re = /([a-zA-Z_:][a-zA-Z0-9_.:-]*)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|\{\s*["'`]([^"'`]*)["'`]\s*\}|([^\s"'=<>`{}]+)))?/g;
  let m;
  while ((m = re.exec(attrString)) !== null) {
    const key = m[1].toLowerCase();
    const val = m[2] ?? m[3] ?? m[4] ?? m[5] ?? true;
    attrs[key] = val;
  }
  return attrs;
}

/**
 * Recursively collect candidate payment-page files from configured paths.
 */
function discoverTargetFiles(rootDir, pathsInput, options = {}) {
  const rawEntries = Array.isArray(pathsInput)
    ? pathsInput
    : String(pathsInput || '.')
        .split(/[\r\n,]+/)
        .map((s) => s.trim())
        .filter(Boolean);

  const entries = rawEntries.length > 0 ? rawEntries : ['.'];
  const collected = new Set();

  function walk(absPath) {
    if (!fs.existsSync(absPath)) return;
    const stat = fs.statSync(absPath);
    if (stat.isFile()) {
      const ext = path.extname(absPath).toLowerCase();
      if (SUPPORTED_EXTENSIONS.has(ext)) {
        collected.add(path.resolve(absPath));
      }
      return;
    }
    if (!stat.isDirectory()) return;
    const base = path.basename(absPath);
    if (IGNORED_DIRS.has(base) && absPath !== path.resolve(rootDir)) return;
    for (const dirent of fs.readdirSync(absPath, { withFileTypes: true })) {
      if (dirent.isDirectory() && IGNORED_DIRS.has(dirent.name)) continue;
      walk(path.join(absPath, dirent.name));
    }
  }

  for (const entry of entries) {
    const abs = path.isAbsolute(entry) ? entry : path.resolve(rootDir, entry);
    walk(abs);
  }

  const sorted = [...collected]
    .map((abs) => ({
      abs,
      rel: path.relative(rootDir, abs).replace(/\\/g, '/')
    }))
    .sort((a, b) => a.rel.localeCompare(b.rel));

  const maxFiles = options.isPro ? Infinity : (options.maxFiles || FREE_LIMITS.maxFiles);
  const truncatedFiles = sorted.length > maxFiles ? sorted.length - maxFiles : 0;
  return {
    files: sorted.slice(0, maxFiles),
    totalDiscovered: sorted.length,
    truncatedFiles
  };
}

/**
 * Parse a single source/template/HTML file for scripts, meta CSP tags, and dynamic sinks.
 */
function extractFromSource(content, relPath) {
  const masked = maskHtmlCommentsPreservingLines(content);
  const scripts = [];
  const metaCspEntries = [];
  const dynamicSinks = [];

  // 1. <meta http-equiv="Content-Security-Policy" content="...">
  const metaRe = /<meta\b([^>]*?)>/gi;
  let mm;
  while ((mm = metaRe.exec(masked)) !== null) {
    const attrs = parseAttributes(mm[1]);
    if (String(attrs['http-equiv'] || '').toLowerCase() === 'content-security-policy' && typeof attrs.content === 'string') {
      const { line } = getLineCol(masked, mm.index);
      metaCspEntries.push({ file: relPath, line, content: attrs.content });
    }
  }

  // 2. <script ...>...</script> and Next.js <Script ... /> or <Script ...>...</Script>
  const scriptRe = /<(script|Script)\b([^>]*?)(?:\/>|>([\s\S]*?)<\/\1>)/g;
  let sm;
  while ((sm = scriptRe.exec(masked)) !== null) {
    const tag = sm[1];
    const attrs = parseAttributes(sm[2]);
    const body = sm[3] || '';
    const { line, col } = getLineCol(masked, sm.index);
    const typeAttr = String(attrs.type || '').toLowerCase().trim();

    if (DATA_SCRIPT_TYPES.has(typeAttr)) {
      continue;
    }

    const src = typeof attrs.src === 'string' ? attrs.src.trim() : null;
    const integrity = typeof attrs.integrity === 'string' ? attrs.integrity.trim() : null;
    const crossorigin = attrs.crossorigin !== undefined ? String(attrs.crossorigin) : null;
    const nonce = typeof attrs.nonce === 'string' ? attrs.nonce.trim() : null;

    if (src) {
      const isExternal = /^https?:\/\//i.test(src) || src.startsWith('//');
      scripts.push({
        kind: isExternal ? 'external' : 'self-hosted',
        tag,
        file: relPath,
        line,
        col,
        src,
        integrity,
        crossorigin,
        nonce,
        pspName: matchKnownPspLoader(src)
      });
    } else if (body.trim().length > 0) {
      const inlineHash = sha384Sri(body);
      scripts.push({
        kind: 'inline',
        tag,
        file: relPath,
        line,
        col,
        src: null,
        inlineHash,
        inlinePreview: body.trim().slice(0, 80).replace(/\s+/g, ' '),
        integrity: null,
        crossorigin: null,
        nonce,
        pspName: null
      });
    }
  }

  // 3. <link rel="preload" as="script" href="..."> or rel="modulepreload"
  const linkRe = /<link\b([^>]*?)>/gi;
  let lm;
  while ((lm = linkRe.exec(masked)) !== null) {
    const attrs = parseAttributes(lm[1]);
    const rel = String(attrs.rel || '').toLowerCase();
    const asAttr = String(attrs.as || '').toLowerCase();
    const href = typeof attrs.href === 'string' ? attrs.href.trim() : null;
    if (href && ((rel === 'preload' && asAttr === 'script') || rel === 'modulepreload')) {
      const { line, col } = getLineCol(masked, lm.index);
      const isExternal = /^https?:\/\//i.test(href) || href.startsWith('//');
      scripts.push({
        kind: isExternal ? 'external' : 'self-hosted',
        tag: 'link-preload',
        file: relPath,
        line,
        col,
        src: href,
        integrity: typeof attrs.integrity === 'string' ? attrs.integrity.trim() : null,
        crossorigin: attrs.crossorigin !== undefined ? String(attrs.crossorigin) : null,
        nonce: null,
        pspName: matchKnownPspLoader(href)
      });
    }
  }

  // 4. Dangerous dynamic script loaders / code execution sinks
  const sinkPatterns = [
    { label: 'document.createElement("script")', re: /document\.createElement\s*\(\s*['"`]script['"`]\s*\)/gi },
    { label: 'eval(...)', re: /\beval\s*\(/g },
    { label: 'new Function(...)', re: /\bnew\s+Function\s*\(/g },
    { label: 'document.write("<script...")', re: /document\.write(?:ln)?\s*\([^)]*<script/gi },
    { label: 'innerHTML script injection', re: /\.innerHTML\s*[+]?=\s*[^;\n]*<script/gi }
  ];

  for (const sink of sinkPatterns) {
    let dm;
    while ((dm = sink.re.exec(masked)) !== null) {
      const { line, col } = getLineCol(masked, dm.index);
      dynamicSinks.push({
        file: relPath,
        line,
        col,
        sink: sink.label,
        snippet: dm[0].slice(0, 80)
      });
    }
  }

  return { scripts, metaCspEntries, dynamicSinks };
}

/**
 * Load optional .pci-script-inventory.json manifest.
 */
function loadInventory(rootDir, inventoryPath) {
  if (!inventoryPath) return { exists: false, path: null, entries: [], parseError: null };
  const abs = path.isAbsolute(inventoryPath) ? inventoryPath : path.resolve(rootDir, inventoryPath);
  if (!fs.existsSync(abs)) {
    return { exists: false, path: abs, entries: [], parseError: null };
  }
  try {
    const parsed = JSON.parse(fs.readFileSync(abs, 'utf8'));
    const entries = Array.isArray(parsed) ? parsed : (parsed.scripts || []);
    return { exists: true, path: abs, entries, raw: parsed, parseError: null };
  } catch (err) {
    return { exists: true, path: abs, entries: [], parseError: err.message };
  }
}

function matchInventoryEntry(script, inventoryEntries) {
  for (const entry of inventoryEntries) {
    if (!entry || typeof entry !== 'object') continue;
    if (script.kind === 'inline' && entry.sha384 && entry.sha384 === script.inlineHash) {
      return entry;
    }
    if (script.src && entry.src) {
      if (entry.src === script.src) return entry;
      if (entry.src.endsWith('*') && script.src.startsWith(entry.src.slice(0, -1))) {
        return entry;
      }
    }
  }
  return null;
}

function isDomainAllowed(src, allowedDomains) {
  if (!src || !allowedDomains || allowedDomains.length === 0) return false;
  try {
    const u = new URL(src.startsWith('//') ? `https:${src}` : src);
    const host = u.hostname.toLowerCase();
    return allowedDomains.some((d) => {
      const clean = d.trim().toLowerCase().replace(/^https?:\/\//, '').replace(/\/.*$/, '');
      if (!clean) return false;
      if (clean.startsWith('*.')) {
        const suffix = clean.slice(1);
        return host.endsWith(suffix) || host === clean.slice(2);
      }
      return host === clean;
    });
  } catch {
    return false;
  }
}

/**
 * Audit discovered scripts against PCI-DSS v4.0.1 Req 6.4.3 rules + inventory metadata.
 */
function auditStaticPaymentPages(options) {
  const {
    rootDir,
    paths,
    inventoryPath,
    allowedDomains = [],
    requireSri = true,
    isPro = false,
    now = new Date()
  } = options;

  const discovery = discoverTargetFiles(rootDir, paths, { isPro });
  const inventory = loadInventory(rootDir, inventoryPath);
  const findings = [];
  const allScripts = [];
  const metaCspEntries = [];
  const allDynamicSinks = [];
  let truncatedScripts = 0;

  if (inventory.parseError) {
    findings.push({
      ruleId: 'PCI-643-008',
      severity: 'high',
      pciClause: RULES['PCI-643-008'].pciClause,
      file: inventoryPath || '.pci-script-inventory.json',
      line: 1,
      col: 1,
      message: `Failed to parse script inventory JSON: ${inventory.parseError}`,
      remediation: 'Fix JSON syntax in .pci-script-inventory.json.'
    });
  }

  for (const fileObj of discovery.files) {
    let raw = '';
    try {
      raw = fs.readFileSync(fileObj.abs, 'utf8');
    } catch {
      continue;
    }
    const extracted = extractFromSource(raw, fileObj.rel);
    metaCspEntries.push(...extracted.metaCspEntries);
    allDynamicSinks.push(...extracted.dynamicSinks);

    for (const s of extracted.scripts) {
      if (!isPro && allScripts.length >= FREE_LIMITS.maxScripts) {
        truncatedScripts++;
        continue;
      }
      allScripts.push(s);
    }
  }

  // Validate inventory entries themselves (Req 6.4.3 written justification & review cadence)
  const relInvPath = inventoryPath ? inventoryPath.replace(/\\/g, '/') : '.pci-script-inventory.json';
  const checkedEntryIds = new Set();

  for (const script of allScripts) {
    const matchedEntry = matchInventoryEntry(script, inventory.entries);
    const domainAllowlisted = script.src ? isDomainAllowed(script.src, allowedDomains) : false;

    // 1. Insecure transport (PCI-643-004)
    if (script.src && (/^http:\/\//i.test(script.src) || script.src.startsWith('//'))) {
      findings.push({
        ruleId: 'PCI-643-004',
        severity: RULES['PCI-643-004'].severity,
        pciClause: RULES['PCI-643-004'].pciClause,
        file: script.file,
        line: script.line,
        col: script.col,
        message: `Insecure script URL "${script.src}" — must use explicit https:// on payment pages.`,
        remediation: RULES['PCI-643-004'].remediation
      });
    }

    // 2. Inline script authorization (PCI-643-006)
    if (script.kind === 'inline') {
      if (!matchedEntry) {
        script.authorized = false;
        findings.push({
          ruleId: 'PCI-643-006',
          severity: RULES['PCI-643-006'].severity,
          pciClause: RULES['PCI-643-006'].pciClause,
          file: script.file,
          line: script.line,
          col: script.col,
          message: `Unapproved inline <script> block (${script.inlineHash}). Preview: "${script.inlinePreview}"`,
          remediation: RULES['PCI-643-006'].remediation
        });
      } else {
        script.authorized = true;
        script.inventoryEntry = matchedEntry;
      }
    }

    // 3. External & self-hosted script authorization (PCI-643-001)
    if (script.kind === 'external' || script.kind === 'self-hosted') {
      const authorized = Boolean(matchedEntry) || (script.kind === 'self-hosted' && !inventory.exists) || domainAllowlisted;
      script.authorized = authorized;
      script.inventoryEntry = matchedEntry;

      if (!authorized) {
        findings.push({
          ruleId: 'PCI-643-001',
          severity: RULES['PCI-643-001'].severity,
          pciClause: RULES['PCI-643-001'].pciClause,
          file: script.file,
          line: script.line,
          col: script.col,
          message: `Unauthorized script "${script.src}" is not registered in ${relInvPath} or allowed-domains.`,
          remediation: RULES['PCI-643-001'].remediation
        });
      }
    }

    // 4. External script SRI, crossorigin, and floating CDN checks
    if (script.kind === 'external') {
      if (isFloatingCdnUrl(script.src)) {
        findings.push({
          ruleId: 'PCI-643-005',
          severity: RULES['PCI-643-005'].severity,
          pciClause: RULES['PCI-643-005'].pciClause,
          file: script.file,
          line: script.line,
          col: script.col,
          message: `Floating/unpinned CDN script "${script.src}" can silently change upstream without authorization.`,
          remediation: RULES['PCI-643-005'].remediation
        });
      }

      const cspDocumentedPsp =
        Boolean(script.pspName) &&
        matchedEntry &&
        String(matchedEntry.integrity_method || '').toLowerCase() === 'csp';

      if (requireSri && !cspDocumentedPsp) {
        if (!script.integrity) {
          const pspHint = script.pspName
            ? ` (${script.pspName} rotates dynamically — set integrity_method: "csp" in .pci-script-inventory.json and pair with a strict CSP)`
            : '';
          findings.push({
            ruleId: 'PCI-643-002',
            severity: RULES['PCI-643-002'].severity,
            pciClause: RULES['PCI-643-002'].pciClause,
            file: script.file,
            line: script.line,
            col: script.col,
            message: `External script "${script.src}" is missing a Subresource Integrity (SRI) hash${pspHint}.`,
            remediation: RULES['PCI-643-002'].remediation
          });
        } else if (!isValidSriHash(script.integrity)) {
          findings.push({
            ruleId: 'PCI-643-002',
            severity: RULES['PCI-643-002'].severity,
            pciClause: RULES['PCI-643-002'].pciClause,
            file: script.file,
            line: script.line,
            col: script.col,
            message: `External script "${script.src}" has malformed SRI integrity value "${script.integrity}".`,
            remediation: RULES['PCI-643-002'].remediation
          });
        } else if (!script.crossorigin) {
          findings.push({
            ruleId: 'PCI-643-003',
            severity: RULES['PCI-643-003'].severity,
            pciClause: RULES['PCI-643-003'].pciClause,
            file: script.file,
            line: script.line,
            col: script.col,
            message: `External script "${script.src}" defines SRI integrity but omits crossorigin="anonymous".`,
            remediation: RULES['PCI-643-003'].remediation
          });
        }
      }
    }

    // 5. Inventory entry metadata quality & expiration check (PCI-643-008)
    if (matchedEntry) {
      const entryKey = matchedEntry.id || matchedEntry.src || matchedEntry.sha384;
      if (!checkedEntryIds.has(entryKey)) {
        checkedEntryIds.add(entryKey);
        const issues = [];
        if (!matchedEntry.business_justification || String(matchedEntry.business_justification).trim().length < 12) {
          issues.push('missing substantive business_justification (>=12 chars)');
        }
        if (!matchedEntry.owner) issues.push('missing owner');
        if (!matchedEntry.authorized_by) issues.push('missing authorized_by');
        if (!matchedEntry.authorized_date) issues.push('missing authorized_date');
        if (matchedEntry.review_due_date) {
          const due = new Date(matchedEntry.review_due_date);
          if (Number.isNaN(due.getTime()) || now > due) {
            issues.push(`review_due_date expired (${matchedEntry.review_due_date})`);
          }
        }
        if (issues.length > 0) {
          findings.push({
            ruleId: 'PCI-643-008',
            severity: RULES['PCI-643-008'].severity,
            pciClause: RULES['PCI-643-008'].pciClause,
            file: relInvPath,
            line: 1,
            col: 1,
            message: `Inventory record "${entryKey}" incomplete/expired: ${issues.join('; ')}.`,
            remediation: RULES['PCI-643-008'].remediation
          });
        }
      }
    }
  }

  // 6. Dynamic script loaders (PCI-643-007)
  for (const sink of allDynamicSinks) {
    findings.push({
      ruleId: 'PCI-643-007',
      severity: RULES['PCI-643-007'].severity,
      pciClause: RULES['PCI-643-007'].pciClause,
      file: sink.file,
      line: sink.line,
      col: sink.col,
      message: `Dynamic script execution sink detected (${sink.sink}) on payment page.`,
      remediation: RULES['PCI-643-007'].remediation
    });
  }

  return {
    discovery,
    inventory,
    scripts: allScripts,
    truncatedScripts,
    metaCspEntries,
    dynamicSinks: allDynamicSinks,
    findings
  };
}

/**
 * Generate a draft .pci-script-inventory.json from discovered scripts (Pro bootstrap helper).
 */
function buildDraftInventory(scripts, todayIso = new Date().toISOString().slice(0, 10)) {
  const nextYear = new Date(todayIso);
  nextYear.setUTCFullYear(nextYear.getUTCFullYear() + 1);
  const reviewDue = nextYear.toISOString().slice(0, 10);

  const seen = new Set();
  const records = [];
  let idx = 1;

  for (const s of scripts) {
    const key = s.kind === 'inline' ? s.inlineHash : s.src;
    if (!key || seen.has(key)) continue;
    seen.add(key);

    records.push({
      id: `SCRIPT-${String(idx++).padStart(3, '0')}`,
      kind: s.kind,
      src: s.src || undefined,
      sha384: s.kind === 'inline' ? s.inlineHash : (s.integrity || undefined),
      psp_detected: s.pspName || undefined,
      integrity_method: s.pspName ? 'csp' : (s.kind === 'external' ? 'sri' : 'self-hosted-hash'),
      owner: 'REPLACE_WITH_TEAM_OWNER',
      business_justification: s.pspName
        ? `Required ${s.pspName} payment tokenization SDK for checkout form.`
        : 'REPLACE_WITH_WRITTEN_BUSINESS_JUSTIFICATION',
      authorized_by: 'REPLACE_WITH_SECURITY_APPROVER',
      authorized_date: todayIso,
      review_due_date: reviewDue,
      found_in: [s.file]
    });
  }

  return {
    schema: 'paypage-guard/inventory/v1',
    pciStandard: 'PCI-DSS v4.0.1 Req 6.4.3',
    generatedAt: new Date().toISOString(),
    scripts: records
  };
}

exports.sha384Sri = sha384Sri;
exports.isValidSriHash = isValidSriHash;
exports.isFloatingCdnUrl = isFloatingCdnUrl;
exports.discoverTargetFiles = discoverTargetFiles;
exports.extractFromSource = extractFromSource;
exports.loadInventory = loadInventory;
exports.auditStaticPaymentPages = auditStaticPaymentPages;
exports.buildDraftInventory = buildDraftInventory;
exports.SUPPORTED_EXTENSIONS = SUPPORTED_EXTENSIONS;

};

// ===== MODULE ./live-monitor.mjs =====
__moduleFactories['./live-monitor.mjs'] = function(exports, module, __req) {
// Req 11.6.1 Live Payment-Page HTTP Header & Script Cryptographic Tamper Monitor (Zero Dependencies)
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { RULES } = __req('./rules.mjs');
const { SECURITY_HEADER_KEYS, auditSecurityHeadersMap } = __req('./csp.mjs');
const { extractFromSource, sha384Sri } = __req('./scanner.mjs');
const { FREE_LIMITS } = __req('./license.mjs');
const BLOCKED_HOSTS = new Set([
  '169.254.169.254',
  'metadata.google.internal',
  'metadata.goog',
  '100.100.100.200'
]);

const MAX_BODY_BYTES = 2 * 1024 * 1024; // 2 MB cap per fetched page or script

function validateTargetUrl(rawUrl, options = {}) {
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

function hashCanonicalHeaders(headersMap) {
  const canonical = Object.keys(headersMap)
    .sort()
    .map((k) => `${k}:${headersMap[k]}`)
    .join('\n');
  return sha384Sri(canonical);
}

/**
 * Snapshot a live payment page URL: security headers + script inventory + optional external script SHA-384 hashes.
 */
async function snapshotLiveUrl(rawUrl, options = {}) {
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
function diffAgainstBaseline(snapshot, baselineEntry) {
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
async function runLiveMonitor(options) {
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

exports.snapshotLiveUrl = snapshotLiveUrl;
exports.runLiveMonitor = runLiveMonitor;
exports.validateTargetUrl = validateTargetUrl;
exports.hashCanonicalHeaders = hashCanonicalHeaders;
exports.diffAgainstBaseline = diffAgainstBaseline;

};

// ===== MODULE ./reporters.mjs =====
__moduleFactories['./reporters.mjs'] = function(exports, module, __req) {
// GitHub PR Annotations, Step Summary, JSON, Pro SARIF 2.1.0, Pro QSA Evidence Pack & Tamper Alert Reporters
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { RULES, SEVERITY_ORDER } = __req('./rules.mjs');
const ACTION_VERSION = '1.0.0';

function escapeGitHubCommandValue(val) {
  return String(val ?? '')
    .replace(/%/g, '%25')
    .replace(/\r/g, '%0D')
    .replace(/\n/g, '%0A');
}

function escapeGitHubCommandProp(val) {
  return escapeGitHubCommandValue(val).replace(/:/g, '%3A').replace(/,/g, '%2C');
}

function formatGitHubAnnotation(finding) {
  const level = finding.severity === 'critical' || finding.severity === 'high' ? 'error' : 'warning';
  const props = [];
  if (finding.file) props.push(`file=${escapeGitHubCommandProp(finding.file)}`);
  if (finding.line) props.push(`line=${Number(finding.line) || 1}`);
  if (finding.col) props.push(`col=${Number(finding.col) || 1}`);
  props.push(`title=${escapeGitHubCommandProp(`[${finding.ruleId}] ${finding.pciClause}`)}`);
  return `::${level} ${props.join(',')}::${escapeGitHubCommandValue(finding.message)}`;
}

function computeComplianceScore(findings) {
  let penalty = 0;
  for (const f of findings) {
    if (f.severity === 'critical') penalty += 22;
    else if (f.severity === 'high') penalty += 12;
    else if (f.severity === 'medium') penalty += 5;
    else penalty += 2;
  }
  return Math.max(0, 100 - penalty);
}

function summarizeCounts(findings) {
  const counts = { critical: 0, high: 0, medium: 0, low: 0, total: findings.length };
  for (const f of findings) {
    const sev = String(f.severity || 'low').toLowerCase();
    if (counts[sev] !== undefined) counts[sev]++;
  }
  return counts;
}

function sortFindings(findings) {
  return [...findings].sort((a, b) => {
    const sevDiff = (SEVERITY_ORDER[b.severity] || 0) - (SEVERITY_ORDER[a.severity] || 0);
    if (sevDiff !== 0) return sevDiff;
    const fDiff = String(a.file || '').localeCompare(String(b.file || ''));
    if (fDiff !== 0) return fDiff;
    return (a.line || 0) - (b.line || 0);
  });
}

function buildStepSummaryMarkdown(report) {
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
function buildSarifReport(report) {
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
function buildQsaInventoryCsv(report) {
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
function buildQsaEvidenceMarkdown(report) {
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
function buildTamperAlertPayload(report) {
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

function writeGitHubOutput(outputFile, kvMap) {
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

function writeArtifacts(outputDir, report) {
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

exports.formatGitHubAnnotation = formatGitHubAnnotation;
exports.computeComplianceScore = computeComplianceScore;
exports.summarizeCounts = summarizeCounts;
exports.sortFindings = sortFindings;
exports.buildStepSummaryMarkdown = buildStepSummaryMarkdown;
exports.buildSarifReport = buildSarifReport;
exports.buildQsaInventoryCsv = buildQsaInventoryCsv;
exports.buildQsaEvidenceMarkdown = buildQsaEvidenceMarkdown;
exports.buildTamperAlertPayload = buildTamperAlertPayload;
exports.writeGitHubOutput = writeGitHubOutput;
exports.writeArtifacts = writeArtifacts;
exports.ACTION_VERSION = ACTION_VERSION;

};

// ===== MODULE ./index.mjs =====
__moduleFactories['./index.mjs'] = function(exports, module, __req) {
// PayPageGuard Main GitHub Action & CLI Entrypoint (Zero Dependencies, Node 24)
const fs = require('node:fs');
const path = require('node:path');
const { RULES, severityMeetsThreshold } = __req('./rules.mjs');
const { verifyLicenseKey } = __req('./license.mjs');
const { auditStaticPaymentPages, buildDraftInventory } = __req('./scanner.mjs');
const { scanStaticCspConfigs } = __req('./csp.mjs');
const { runLiveMonitor } = __req('./live-monitor.mjs');
const { ACTION_VERSION, formatGitHubAnnotation, computeComplianceScore, summarizeCounts, sortFindings, buildStepSummaryMarkdown, writeGitHubOutput, writeArtifacts } = __req('./reporters.mjs');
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
async function runPayPageGuard(config = {}) {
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

async function main() {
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

exports.runPayPageGuard = runPayPageGuard;
exports.main = main;

};

module.exports = __req('./index.mjs');
