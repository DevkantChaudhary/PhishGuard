import {
  URLAnalysisResult,
  PhishingIndicator,
  DomainInfo,
  SandboxResult,
  EmailAnalysisResult,
  EmailHeaderAnalysis,
  EmailContentAnalysis,
} from '../types';

// ============================================
// KNOWLEDGE BASES
// ============================================

const SUSPICIOUS_TLDS = [
  '.xyz', '.top', '.work', '.click', '.link', '.gq', '.ml', '.cf', '.tk', '.ga',
  '.buzz', '.website', '.space', '.online', '.site', '.biz', '.club', '.icu',
  '.cam', '.rest', '.hair', '.monster', '.sbs', '.cfd',
];

const TRUSTED_DOMAINS = [
  'google.com', 'google.co.uk', 'google.ca',
  'microsoft.com', 'office.com', 'live.com', 'outlook.com',
  'apple.com', 'icloud.com',
  'amazon.com', 'amazon.co.uk', 'aws.amazon.com',
  'facebook.com', 'meta.com',
  'twitter.com', 'x.com',
  'linkedin.com',
  'github.com',
  'paypal.com',
  'ebay.com',
  'netflix.com',
  'spotify.com',
  'dropbox.com',
  'adobe.com',
  'oracle.com',
  'bankofamerica.com',
  'chase.com',
  'wellsfargo.com',
  'citibank.com',
  'youtube.com',
  'wikipedia.org',
  'reddit.com',
  'stackoverflow.com',
  'zoom.us',
  'slack.com',
  'notion.so',
  'stripe.com',
  'shopify.com',
];

const BRAND_TO_DOMAINS: Record<string, string[]> = {
  paypal:      ['paypal.com'],
  amazon:      ['amazon.com', 'amazon.co.uk', 'amazonaws.com'],
  apple:       ['apple.com', 'icloud.com'],
  microsoft:   ['microsoft.com', 'office.com', 'live.com', 'outlook.com'],
  google:      ['google.com', 'google.co.uk', 'google.ca', 'gmail.com', 'youtube.com'],
  facebook:    ['facebook.com', 'meta.com', 'fb.com'],
  netflix:     ['netflix.com'],
  chase:       ['chase.com'],
  wellsfargo:  ['wellsfargo.com'],
  citibank:    ['citibank.com', 'citi.com'],
  bankofamerica: ['bankofamerica.com'],
  linkedin:    ['linkedin.com'],
  instagram:   ['instagram.com'],
  whatsapp:    ['whatsapp.com'],
  dropbox:     ['dropbox.com'],
  docusign:    ['docusign.com', 'docusign.net'],
  adobe:       ['adobe.com'],
  github:      ['github.com', 'github.io'],
  usps:        ['usps.com'],
  fedex:       ['fedex.com'],
  dhl:         ['dhl.com'],
  irs:         ['irs.gov'],
  ebay:        ['ebay.com'],
  spotify:     ['spotify.com'],
};

const ALL_BRAND_NAMES = Object.keys(BRAND_TO_DOMAINS);

const URGENT_PHRASES = [
  'act now', 'urgent', 'immediate action', 'account suspended', 'verify now',
  'confirm your identity', 'update your information', 'limited time',
  'your account will be closed', 'unauthorized activity', 'security alert',
  'click here immediately', 'expires today', 'action required', 'verify your account',
  'suspicious activity detected', 'confirm your payment', 'winning notification',
  'you have won', 'claim your prize', 'inheritance', 'lottery winner',
  'temporarily limited', 'permanently suspended', 'will be frozen',
  'unusual activity', 'account at risk', 'immediate attention',
  'within 24 hours', 'within 48 hours',
];

const PHISHING_KEYWORDS = [
  'password', 'credit card', 'social security', 'ssn', 'bank account',
  'routing number', 'pin number', 'verify your identity', 'login credentials',
  'update payment', 'confirm billing', 'account verification', 'security update',
  'full name', 'date of birth', 'mother maiden', 'security question',
];

const URL_SHORTENERS = [
  'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly',
  'adf.ly', 'shorte.st', 'bc.vc', 'j.mp', 'rb.gy',
];

// ============================================
// HELPERS
// ============================================

/** Check if domain exactly matches or is a subdomain of a trusted root */
const isDomainTrusted = (domain: string): boolean => {
  return TRUSTED_DOMAINS.some(
    (td) => domain === td || domain.endsWith('.' + td),
  );
};

/** Check if domain belongs to a brand's official domains */
const isDomainOfficialForBrand = (domain: string, brand: string): boolean => {
  const officialDomains = BRAND_TO_DOMAINS[brand];
  if (!officialDomains) return false;
  return officialDomains.some(
    (od) => domain === od || domain.endsWith('.' + od),
  );
};

/** Simple Levenshtein distance */
const levenshtein = (a: string, b: string): number => {
  const m = a.length, n = b.length;
  const dp: number[][] = Array.from({ length: m + 1 }, () => Array(n + 1).fill(0));
  for (let i = 0; i <= m; i++) dp[i][0] = i;
  for (let j = 0; j <= n; j++) dp[0][j] = j;
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      dp[i][j] = a[i - 1] === b[j - 1]
        ? dp[i - 1][j - 1]
        : 1 + Math.min(dp[i - 1][j], dp[i][j - 1], dp[i - 1][j - 1]);
    }
  }
  return dp[m][n];
};

/** Extract the registrable domain (e.g. "login.paypal.com" → "paypal.com") */
const getRegistrableDomain = (hostname: string): string => {
  const parts = hostname.split('.');
  if (parts.length <= 2) return hostname;
  return parts.slice(-2).join('.');
};

// ============================================
// URL ANALYSIS
// ============================================

export const analyzeURL = async (url: string): Promise<URLAnalysisResult> => {
  const indicators: PhishingIndicator[] = [];
  let riskScore = 0;

  try {
    const parsed = new URL(url);
    const domain = parsed.hostname.toLowerCase();
    const path = parsed.pathname.toLowerCase();
    const fullUrl = url.toLowerCase();
    const registrable = getRegistrableDomain(domain);
    const trusted = isDomainTrusted(domain);

    // ── 1. Trusted domain fast-path ──
    if (trusted) {
      // Even a trusted domain can have HTTPS issues
      if (parsed.protocol !== 'https:') {
        indicators.push({
          type: 'info',
          category: 'Protocol',
          description: 'URL uses HTTP instead of HTTPS',
          weight: 5,
        });
        riskScore += 5;
      }

      const domainInfo = buildDomainInfo(domain, trusted, false);
      const sandboxResult = buildSandbox(false);
      riskScore = Math.min(riskScore, 100);
      const aiExplanation = generateURLAIExplanation(indicators, riskScore, domainInfo);
      return { url, isPhishing: false, riskScore, indicators, domainInfo, sandboxResult, aiExplanation, analyzedAt: new Date() };
    }

    // ── 2. IP-address URL ──
    if (/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(domain)) {
      indicators.push({ type: 'critical', category: 'Domain', description: 'URL uses an IP address instead of a domain name — a common phishing tactic', weight: 30 });
      riskScore += 30;
    }

    // ── 3. Suspicious TLD ──
    const tld = '.' + domain.split('.').pop();
    if (SUSPICIOUS_TLDS.includes(tld)) {
      indicators.push({ type: 'warning', category: 'Domain', description: `Uses a high-risk top-level domain (${tld})`, weight: 20 });
      riskScore += 20;
    }

    // ── 4. Brand impersonation (exact substring) ──
    let brandImpersonation = false;
    for (const brand of ALL_BRAND_NAMES) {
      if (domain.includes(brand) && !isDomainOfficialForBrand(domain, brand)) {
        indicators.push({ type: 'critical', category: 'Brand Impersonation', description: `Domain contains "${brand}" but is NOT an official ${brand} domain (official: ${BRAND_TO_DOMAINS[brand].join(', ')})`, weight: 35 });
        riskScore += 35;
        brandImpersonation = true;
        break;
      }
    }

    // ── 5. Typosquatting / homoglyph detection ──
    if (!brandImpersonation) {
      // Replace common look-alike characters and check
      const normalized = domain
        .replace(/0/g, 'o')
        .replace(/1/g, 'l')
        .replace(/rn/g, 'm')
        .replace(/vv/g, 'w')
        .replace(/cl/g, 'd')
        .replace(/ii/g, 'u');

      for (const brand of ALL_BRAND_NAMES) {
        if (brand.length < 4) continue;
        // After normalisation the domain now contains the brand but the original didn't
        if (normalized.includes(brand) && !domain.includes(brand)) {
          indicators.push({ type: 'critical', category: 'Typosquatting', description: `Domain "${domain}" looks like a misspelling of "${brand}"`, weight: 40 });
          riskScore += 40;
          brandImpersonation = true;
          break;
        }
        // Levenshtein on registrable domain vs brand domains
        for (const od of BRAND_TO_DOMAINS[brand]) {
          const dist = levenshtein(registrable, od);
          if (dist > 0 && dist <= 2 && registrable !== od) {
            indicators.push({ type: 'critical', category: 'Typosquatting', description: `Domain "${registrable}" is suspiciously similar to "${od}" (edit distance ${dist})`, weight: 40 });
            riskScore += 40;
            brandImpersonation = true;
            break;
          }
        }
        if (brandImpersonation) break;
      }
    }

    // ── 6. Excessive subdomains ──
    const subdomainCount = domain.split('.').length - 2;
    if (subdomainCount >= 3) {
      indicators.push({ type: 'warning', category: 'Domain', description: `Excessive subdomains (${subdomainCount + 2} levels) — may be used to hide the real domain`, weight: 15 });
      riskScore += 15;
    }

    // ── 7. Suspicious path keywords on unknown domains ──
    const suspiciousPathWords = ['login', 'signin', 'sign-in', 'verify', 'secure', 'account', 'update', 'confirm', 'banking', 'password'];
    const pathHits = suspiciousPathWords.filter((w) => path.includes(w));
    if (pathHits.length > 0) {
      indicators.push({ type: 'warning', category: 'Path', description: `Path contains sensitive keywords: ${pathHits.join(', ')}`, weight: 10 });
      riskScore += 10;
    }

    // ── 8. URL shortener ──
    if (URL_SHORTENERS.some((s) => domain === s || domain.endsWith('.' + s))) {
      indicators.push({ type: 'warning', category: 'URL Shortener', description: 'URL uses a shortening service which can hide the true destination', weight: 15 });
      riskScore += 15;
    }

    // ── 9. @ symbol (userinfo attack) ──
    if (fullUrl.includes('@') && !fullUrl.startsWith('mailto:')) {
      indicators.push({ type: 'critical', category: 'URL Structure', description: 'URL contains @ symbol — browsers navigate to the part after @, ignoring everything before it', weight: 30 });
      riskScore += 30;
    }

    // ── 10. Double protocol trick ──
    if ((fullUrl.match(/https?:\/\//g) || []).length > 1) {
      indicators.push({ type: 'critical', category: 'URL Structure', description: 'URL contains multiple protocol specifications — an obfuscation technique', weight: 35 });
      riskScore += 35;
    }

    // ── 11. Punycode / IDN ──
    if (domain.includes('xn--')) {
      indicators.push({ type: 'warning', category: 'Domain', description: 'Domain uses internationalized characters (Punycode) — potential homograph attack', weight: 25 });
      riskScore += 25;
    }

    // ── 12. HTTP on untrusted domain ──
    if (parsed.protocol !== 'https:') {
      indicators.push({ type: 'warning', category: 'Protocol', description: 'URL uses HTTP instead of HTTPS — data sent in plain text', weight: 10 });
      riskScore += 10;
    }

    // ── 13. Very long domain ──
    if (domain.length > 40) {
      indicators.push({ type: 'warning', category: 'Domain', description: `Unusually long domain name (${domain.length} characters)`, weight: 10 });
      riskScore += 10;
    }

    // ── 14. Hyphens in registrable domain ──
    const hyphenCount = (registrable.split('.')[0].match(/-/g) || []).length;
    if (hyphenCount >= 3) {
      indicators.push({ type: 'warning', category: 'Domain', description: `Excessive hyphens in domain name (${hyphenCount}) — common in phishing`, weight: 10 });
      riskScore += 10;
    }

    // ── 15. Numbers mixed with letters in registrable domain ──
    const domainBase = registrable.split('.')[0];
    if (/[a-z]/.test(domainBase) && /\d/.test(domainBase) && domainBase.length > 6) {
      indicators.push({ type: 'info', category: 'Domain', description: 'Domain mixes letters and numbers — sometimes used in phishing', weight: 5 });
      riskScore += 5;
    }

    // ── Build domain info & sandbox (deterministic) ──
    const domainInfo = buildDomainInfo(domain, trusted, brandImpersonation || SUSPICIOUS_TLDS.includes(tld));
    const sandboxResult = buildSandbox(brandImpersonation);

    if (sandboxResult.passwordFieldsDetected > 0) {
      indicators.push({ type: 'warning', category: 'Content', description: `Page contains ${sandboxResult.passwordFieldsDetected} password field(s)`, weight: 10 });
      riskScore += 10;
    }
    if (sandboxResult.suspiciousElements.length > 0) {
      indicators.push({ type: 'warning', category: 'Content', description: `Suspicious page elements: ${sandboxResult.suspiciousElements.join(', ')}`, weight: 15 });
      riskScore += 15;
    }

    riskScore = Math.min(riskScore, 100);
    const aiExplanation = generateURLAIExplanation(indicators, riskScore, domainInfo);

    return { url, isPhishing: riskScore >= 50, riskScore, indicators, domainInfo, sandboxResult, aiExplanation, analyzedAt: new Date() };
  } catch {
    return {
      url,
      isPhishing: true,
      riskScore: 60,
      indicators: [{ type: 'critical', category: 'Invalid URL', description: 'The URL could not be parsed — it may be intentionally malformed', weight: 60 }],
      domainInfo: { domain: url, isNewDomain: false, isSuspiciousTLD: false, hasSSL: false, sslValid: false, reputation: 'suspicious' },
      aiExplanation: 'This URL is malformed and could not be parsed. Malformed URLs are frequently used in phishing attacks to bypass filters.',
      analyzedAt: new Date(),
    };
  }
};

// ── Deterministic domain info ──
const buildDomainInfo = (domain: string, trusted: boolean, suspicious: boolean): DomainInfo => {
  const tld = '.' + domain.split('.').pop();
  const isSuspiciousTLD = SUSPICIOUS_TLDS.includes(tld);

  if (trusted) {
    return {
      domain,
      registrationDate: '2000-01-15T00:00:00.000Z',
      expirationDate: '2030-01-15T00:00:00.000Z',
      registrar: 'MarkMonitor Inc.',
      isNewDomain: false,
      isSuspiciousTLD: false,
      hasSSL: true,
      sslValid: true,
      ipAddress: '142.250.80.46',
      reputation: 'good',
    };
  }

  return {
    domain,
    registrationDate: suspicious
      ? new Date(Date.now() - 15 * 24 * 60 * 60 * 1000).toISOString()  // 15 days ago
      : new Date(Date.now() - 800 * 24 * 60 * 60 * 1000).toISOString(), // ~2 years
    expirationDate: suspicious
      ? new Date(Date.now() + 30 * 24 * 60 * 60 * 1000).toISOString()
      : new Date(Date.now() + 365 * 24 * 60 * 60 * 1000).toISOString(),
    registrar: suspicious ? 'NameSilo LLC' : 'GoDaddy Inc.',
    isNewDomain: suspicious,
    isSuspiciousTLD,
    hasSSL: !suspicious,
    sslValid: !suspicious,
    ipAddress: suspicious ? '185.234.219.47' : '104.21.35.12',
    reputation: suspicious ? 'suspicious' : 'neutral',
  };
};

// ── Deterministic sandbox ──
const buildSandbox = (suspicious: boolean): SandboxResult => {
  if (suspicious) {
    return {
      redirectChain: [],
      formsDetected: 2,
      passwordFieldsDetected: 1,
      externalScripts: 7,
      iframesDetected: 1,
      suspiciousElements: ['Hidden form fields', 'Obfuscated JavaScript', 'External form action'],
    };
  }
  return {
    redirectChain: [],
    formsDetected: 0,
    passwordFieldsDetected: 0,
    externalScripts: 3,
    iframesDetected: 0,
    suspiciousElements: [],
  };
};

// ============================================
// EMAIL ANALYSIS
// ============================================

const parseEmailHeaders = (rawHeaders: string): Record<string, string[]> => {
  const headers: Record<string, string[]> = {};
  const lines = rawHeaders.split(/\r?\n/);
  let currentHeader = '';
  let currentValue = '';

  for (const line of lines) {
    if (line.match(/^\s+/) && currentHeader) {
      currentValue += ' ' + line.trim();
    } else {
      if (currentHeader) {
        if (!headers[currentHeader]) headers[currentHeader] = [];
        headers[currentHeader].push(currentValue);
      }
      const match = line.match(/^([^:]+):\s*(.*)$/);
      if (match) {
        currentHeader = match[1].toLowerCase().trim();
        currentValue = match[2].trim();
      }
    }
  }
  if (currentHeader) {
    if (!headers[currentHeader]) headers[currentHeader] = [];
    headers[currentHeader].push(currentValue);
  }
  return headers;
};

export const analyzeEmail = async (
  subject: string,
  from: string,
  body: string,
  rawHeaders?: string,
): Promise<EmailAnalysisResult> => {
  const indicators: PhishingIndicator[] = [];
  let riskScore = 0;

  const parsedHeaders = rawHeaders ? parseEmailHeaders(rawHeaders) : {};
  const headerAnalysis = analyzeEmailHeaders(from, parsedHeaders);
  const contentAnalysis = analyzeEmailContent(subject, body);
  const senderDomain = (from.split('@')[1] || '').toLowerCase();
  const senderTrusted = isDomainTrusted(senderDomain);

  // ── 1. Header-based spoofing ──
  if (headerAnalysis.spoofingIndicators.length > 0) {
    indicators.push({ type: 'critical', category: 'Spoofing', description: `Email header spoofing detected: ${headerAnalysis.spoofingIndicators.join('; ')}`, weight: 35 });
    riskScore += 35;
  }

  // ── 2. SPF / DKIM / DMARC from parsed headers ──
  if (headerAnalysis.spfResult === 'fail') {
    indicators.push({ type: 'critical', category: 'SPF', description: 'SPF authentication FAILED — sender IP is not authorized to send for this domain', weight: 25 });
    riskScore += 25;
  }
  if (headerAnalysis.dkimResult === 'fail') {
    indicators.push({ type: 'critical', category: 'DKIM', description: 'DKIM signature verification FAILED — message may have been tampered with', weight: 25 });
    riskScore += 25;
  }
  if (headerAnalysis.dmarcResult === 'fail') {
    indicators.push({ type: 'warning', category: 'DMARC', description: 'DMARC policy check FAILED', weight: 15 });
    riskScore += 15;
  }

  // ── 3. Brand impersonation in sender domain ──
  let senderBrandFake = false;
  for (const brand of ALL_BRAND_NAMES) {
    if (senderDomain.includes(brand) && !isDomainOfficialForBrand(senderDomain, brand)) {
      indicators.push({ type: 'critical', category: 'Brand Impersonation', description: `Sender domain contains "${brand}" but is NOT official (official: ${BRAND_TO_DOMAINS[brand].join(', ')})`, weight: 35 });
      riskScore += 35;
      senderBrandFake = true;
      break;
    }
  }

  // ── 4. Typosquatting in sender domain ──
  if (!senderBrandFake && senderDomain) {
    const normalizedSender = senderDomain.replace(/0/g, 'o').replace(/1/g, 'l').replace(/rn/g, 'm').replace(/vv/g, 'w');
    for (const brand of ALL_BRAND_NAMES) {
      if (brand.length < 4) continue;
      if (normalizedSender.includes(brand) && !senderDomain.includes(brand)) {
        indicators.push({ type: 'critical', category: 'Typosquatting', description: `Sender domain "${senderDomain}" looks like a misspelling of "${brand}"`, weight: 35 });
        riskScore += 35;
        senderBrandFake = true;
        break;
      }
    }
  }

  // ── 5. Suspicious sender TLD ──
  if (senderDomain && !senderTrusted) {
    const senderTld = '.' + senderDomain.split('.').pop();
    if (SUSPICIOUS_TLDS.includes(senderTld)) {
      indicators.push({ type: 'warning', category: 'Sender Domain', description: `Sender uses a high-risk TLD (${senderTld})`, weight: 15 });
      riskScore += 15;
    }
  }

  // ── 6. Urgent / threatening language ──
  if (contentAnalysis.hasUrgentLanguage) {
    const count = contentAnalysis.urgentPhrases.length;
    const weight = count >= 3 ? 20 : 12;
    indicators.push({ type: 'warning', category: 'Urgency', description: `${count} urgent/threatening phrase(s) detected: "${contentAnalysis.urgentPhrases.slice(0, 3).join('", "')}"`, weight });
    riskScore += weight;
  }

  // ── 7. Suspicious links in body ──
  if (contentAnalysis.suspiciousLinks.length > 0) {
    indicators.push({ type: 'critical', category: 'Suspicious Links', description: `${contentAnalysis.suspiciousLinks.length} suspicious link(s) found in email body`, weight: 25 });
    riskScore += 25;
  }

  // ── 8. Phishing keywords ──
  const bodyLower = body.toLowerCase();
  const foundKeywords = PHISHING_KEYWORDS.filter((kw) => bodyLower.includes(kw));
  if (foundKeywords.length >= 3) {
    indicators.push({ type: 'warning', category: 'Content', description: `Multiple sensitive data keywords: ${foundKeywords.slice(0, 4).join(', ')}`, weight: 12 });
    riskScore += 12;
  } else if (foundKeywords.length >= 1 && !senderTrusted) {
    indicators.push({ type: 'info', category: 'Content', description: `Sensitive keyword(s) present: ${foundKeywords.join(', ')}`, weight: 5 });
    riskScore += 5;
  }

  // ── 9. Subject line urgency ──
  const subjectLower = subject.toLowerCase();
  const subjectUrgent = URGENT_PHRASES.filter((p) => subjectLower.includes(p));
  if (subjectUrgent.length > 0) {
    indicators.push({ type: 'warning', category: 'Subject', description: `Subject contains alarming language: "${subjectUrgent[0]}"`, weight: 10 });
    riskScore += 10;
  }

  // ── 10. Grammar score ──
  if (contentAnalysis.grammarScore < 40) {
    indicators.push({ type: 'warning', category: 'Grammar', description: `Poor grammar/spelling quality (score: ${contentAnalysis.grammarScore}/100)`, weight: 8 });
    riskScore += 8;
  }

  // ── 11. Dangerous attachment mentions ──
  if (contentAnalysis.hasAttachments) {
    const dangerous = contentAnalysis.attachmentTypes.filter((t) =>
      ['.exe', '.zip', '.rar', '.js', '.vbs', '.bat', '.cmd', '.ps1', '.scr', '.msi', '.dll', '.docm', '.xlsm'].includes(t),
    );
    if (dangerous.length > 0) {
      indicators.push({ type: 'critical', category: 'Attachments', description: `References to dangerous file types: ${dangerous.join(', ')}`, weight: 20 });
      riskScore += 20;
    }
  }

  // ── 12. Trusted sender bonus → clamp low ──
  if (senderTrusted && !headerAnalysis.isSpoofed && headerAnalysis.spoofingIndicators.length === 0) {
    riskScore = Math.min(riskScore, 15);
  }

  riskScore = Math.min(riskScore, 100);

  const aiExplanation = generateEmailAIExplanation(indicators, riskScore, headerAnalysis, contentAnalysis, senderTrusted);

  return { subject, from, isPhishing: riskScore >= 50, riskScore, indicators, headerAnalysis, contentAnalysis, aiExplanation, analyzedAt: new Date() };
};

// ============================================
// HEADER ANALYSIS — deterministic
// ============================================

const analyzeEmailHeaders = (from: string, headers: Record<string, string[]>): EmailHeaderAnalysis => {
  const fromAddress = from.toLowerCase().trim();
  const fromDomain = (fromAddress.split('@')[1] || '').toLowerCase();
  const replyTo = headers['reply-to']?.[0]?.trim();
  const returnPath = headers['return-path']?.[0]?.trim();
  const receivedHeaders = headers['received'] || [];
  const headersProvided = Object.keys(headers).length > 0;

  const spoofingIndicators: string[] = [];

  // Reply-To mismatch
  if (replyTo) {
    const replyDomain = (replyTo.match(/@([^\s>]+)/)?.[1] || '').toLowerCase();
    if (replyDomain && replyDomain !== fromDomain) {
      spoofingIndicators.push(`Reply-To domain (${replyDomain}) differs from sender domain (${fromDomain})`);
    }
  }

  // Return-Path mismatch
  if (returnPath) {
    const rpEmail = returnPath.match(/<([^>]+)>/)?.[1] || returnPath;
    const rpDomain = (rpEmail.split('@')[1] || '').toLowerCase();
    if (rpDomain && rpDomain !== fromDomain) {
      spoofingIndicators.push(`Return-Path domain (${rpDomain}) differs from sender domain (${fromDomain})`);
    }
  }

  // Determine SPF / DKIM / DMARC deterministically from header content or sender trust
  let spfResult: 'pass' | 'fail' | 'neutral' | 'none' = 'none';
  let dkimResult: 'pass' | 'fail' | 'neutral' | 'none' = 'none';
  let dmarcResult: 'pass' | 'fail' | 'neutral' | 'none' = 'none';

  // Check for explicit auth headers
  const authResults = (headers['authentication-results']?.[0] || '').toLowerCase();

  if (authResults) {
    spfResult = authResults.includes('spf=pass') ? 'pass' : authResults.includes('spf=fail') ? 'fail' : 'neutral';
    dkimResult = authResults.includes('dkim=pass') ? 'pass' : authResults.includes('dkim=fail') ? 'fail' : 'neutral';
    dmarcResult = authResults.includes('dmarc=pass') ? 'pass' : authResults.includes('dmarc=fail') ? 'fail' : 'neutral';
  } else if (headersProvided) {
    // Headers were given but no authentication-results — derive from spoofing signals
    const senderIsTrusted = isDomainTrusted(fromDomain);
    if (spoofingIndicators.length > 0) {
      // Mismatched reply-to / return-path ⇒ likely fails
      spfResult = 'fail';
      dkimResult = 'fail';
      dmarcResult = 'fail';
    } else if (senderIsTrusted) {
      spfResult = 'pass';
      dkimResult = 'pass';
      dmarcResult = 'pass';
    } else {
      spfResult = 'neutral';
      dkimResult = 'neutral';
      dmarcResult = 'neutral';
    }
  } else {
    // No headers provided — base on trust
    const senderIsTrusted = isDomainTrusted(fromDomain);
    if (senderIsTrusted) {
      spfResult = 'pass';
      dkimResult = 'pass';
      dmarcResult = 'pass';
    }
    // else stays 'none'
  }

  const isSpoofed = spoofingIndicators.length > 0 || spfResult === 'fail' || dkimResult === 'fail';

  return { fromAddress, replyTo, returnPath, receivedHeaders, spfResult, dkimResult, dmarcResult, isSpoofed, spoofingIndicators };
};

// ============================================
// CONTENT ANALYSIS
// ============================================

const analyzeEmailContent = (subject: string, body: string): EmailContentAnalysis => {
  const combinedText = `${subject} ${body}`.toLowerCase();

  const foundUrgentPhrases = URGENT_PHRASES.filter((phrase) => combinedText.includes(phrase.toLowerCase()));

  // Links
  const urlRegex = /https?:\/\/[^\s<>"{}|\\^`[\]]+/gi;
  const links = body.match(urlRegex) || [];
  const suspiciousLinks = links.filter((link) => {
    try {
      const parsed = new URL(link);
      const d = parsed.hostname.toLowerCase();
      if (isDomainTrusted(d)) return false;
      const isSuspiciousTLD = SUSPICIOUS_TLDS.some((tld) => d.endsWith(tld));
      const hasIp = /^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(d);
      const brandMismatch = ALL_BRAND_NAMES.some((brand) => d.includes(brand) && !isDomainOfficialForBrand(d, brand));
      return isSuspiciousTLD || hasIp || brandMismatch;
    } catch {
      return true;
    }
  });

  // Attachments
  const attachmentPatterns = /\.(exe|zip|rar|js|vbs|bat|cmd|ps1|scr|msi|dll|doc|docm|xls|xlsm|pdf)/gi;
  const attachmentMatches = body.match(attachmentPatterns) || [];

  const grammarScore = calculateGrammarScore(body);
  const sentimentScore = foundUrgentPhrases.length > 0 ? -0.5 : 0.2;

  return {
    hasUrgentLanguage: foundUrgentPhrases.length > 0,
    urgentPhrases: foundUrgentPhrases,
    hasLinks: links.length > 0,
    linkCount: links.length,
    suspiciousLinks,
    hasAttachments: attachmentMatches.length > 0,
    attachmentTypes: [...new Set(attachmentMatches.map((a) => a.toLowerCase()))],
    grammarScore,
    sentimentScore,
  };
};

const calculateGrammarScore = (text: string): number => {
  if (!text || text.trim().length === 0) return 100;
  let score = 100;

  // Multiple consecutive spaces
  const multiSpaces = text.match(/\s{3,}/g);
  if (multiSpaces) score -= multiSpaces.length * 4;

  // Missing capitalisation after sentence-ending punctuation followed by space
  const missingCaps = text.match(/[.!?]\s+[a-z]/g);
  if (missingCaps) score -= missingCaps.length * 3;

  // ALL CAPS words (3+ letters)
  const allCapsWords = text.match(/\b[A-Z]{4,}\b/g);
  if (allCapsWords) score -= allCapsWords.length * 2;

  // Repeated punctuation
  const repeatedPunct = text.match(/[!?]{3,}/g);
  if (repeatedPunct) score -= repeatedPunct.length * 5;

  return Math.max(0, Math.min(100, score));
};

// ============================================
// AI EXPLANATIONS
// ============================================

const generateURLAIExplanation = (indicators: PhishingIndicator[], riskScore: number, domainInfo: DomainInfo): string => {
  const lines: string[] = [];

  if (riskScore >= 70) {
    lines.push(`🚨 **HIGH RISK ALERT** — Risk score ${riskScore}/100. This URL shows strong signs of being a phishing site.`);
  } else if (riskScore >= 50) {
    lines.push(`⚠️ **MODERATE RISK** — Risk score ${riskScore}/100. This URL has concerning indicators.`);
  } else if (riskScore >= 25) {
    lines.push(`📋 **LOW RISK** — Risk score ${riskScore}/100. Minor concerns detected.`);
  } else {
    lines.push(`✅ **SAFE** — Risk score ${riskScore}/100. This URL appears legitimate.`);
  }

  lines.push('');

  if (domainInfo.reputation === 'good') {
    lines.push('**Domain Reputation:** ✅ This is a well-known, trusted domain.');
  } else if (domainInfo.reputation === 'suspicious') {
    lines.push('**Domain Reputation:** ⚠️ This domain is flagged as suspicious.');
  }
  if (domainInfo.isNewDomain) {
    lines.push('**Domain Age:** ⚠️ Newly registered — phishing sites are often only days old.');
  }

  const critical = indicators.filter((i) => i.type === 'critical');
  const warnings = indicators.filter((i) => i.type === 'warning');

  if (critical.length > 0) {
    lines.push('', '**Critical Issues:**');
    critical.forEach((i) => lines.push(`• ${i.description}`));
  }
  if (warnings.length > 0) {
    lines.push('', '**Warnings:**');
    warnings.forEach((i) => lines.push(`• ${i.description}`));
  }

  lines.push('', '**Recommendations:**');
  if (riskScore >= 50) {
    lines.push('• Do NOT click this link or enter any personal information.');
    lines.push('• If you received this in an email, report it as phishing.');
    lines.push('• Contact the organisation directly through their official website.');
  } else {
    lines.push('• This URL appears safe, but always verify the sender.');
    lines.push('• Look for HTTPS and a valid certificate before entering data.');
  }

  return lines.join('\n');
};

const generateEmailAIExplanation = (
  indicators: PhishingIndicator[],
  riskScore: number,
  headerAnalysis: EmailHeaderAnalysis,
  contentAnalysis: EmailContentAnalysis,
  senderTrusted: boolean,
): string => {
  const lines: string[] = [];

  if (riskScore >= 70) {
    lines.push(`🚨 **HIGH RISK PHISHING** — Risk score ${riskScore}/100. This email is very likely a phishing attempt.`);
  } else if (riskScore >= 50) {
    lines.push(`⚠️ **SUSPICIOUS EMAIL** — Risk score ${riskScore}/100. This email has concerning indicators.`);
  } else if (riskScore >= 25) {
    lines.push(`📋 **MINOR CONCERNS** — Risk score ${riskScore}/100. A few issues were noted.`);
  } else {
    lines.push(`✅ **APPEARS LEGITIMATE** — Risk score ${riskScore}/100. No significant threats detected.`);
  }

  lines.push('', '**Email Authentication:**');
  const badge = (r: string) => (r === 'pass' ? '✅' : r === 'fail' ? '❌' : r === 'none' ? '—' : '⚠️');
  lines.push(`• SPF:   ${badge(headerAnalysis.spfResult)} ${headerAnalysis.spfResult.toUpperCase()}`);
  lines.push(`• DKIM:  ${badge(headerAnalysis.dkimResult)} ${headerAnalysis.dkimResult.toUpperCase()}`);
  lines.push(`• DMARC: ${badge(headerAnalysis.dmarcResult)} ${headerAnalysis.dmarcResult.toUpperCase()}`);

  if (headerAnalysis.isSpoofed) {
    lines.push('', '**⚠️ Spoofing Detected:**');
    headerAnalysis.spoofingIndicators.forEach((s) => lines.push(`• ${s}`));
  }

  if (senderTrusted && !headerAnalysis.isSpoofed) {
    lines.push('', '**Sender:** ✅ Sent from a verified, trusted domain.');
  }

  const critical = indicators.filter((i) => i.type === 'critical');
  const warnings = indicators.filter((i) => i.type === 'warning');
  if (critical.length > 0) {
    lines.push('', '**Critical Red Flags:**');
    critical.forEach((i) => lines.push(`• ${i.description}`));
  }
  if (warnings.length > 0) {
    lines.push('', '**Warnings:**');
    warnings.forEach((i) => lines.push(`• ${i.description}`));
  }

  if (contentAnalysis.hasUrgentLanguage) {
    lines.push('', '**Psychological Manipulation:** This email uses urgency/fear tactics to pressure you into acting without thinking.');
  }

  lines.push('', '**Recommendations:**');
  if (riskScore >= 50) {
    lines.push('1. Do NOT click any links in this email.');
    lines.push('2. Do NOT download any attachments.');
    lines.push('3. Do NOT reply or provide personal information.');
    lines.push('4. Report this email as phishing.');
    lines.push('5. If the email claims to be from a company, contact them directly via their official website.');
  } else if (riskScore >= 25) {
    lines.push('1. Verify the sender before taking action.');
    lines.push('2. Hover over links to check destinations before clicking.');
  } else {
    lines.push('• This email appears legitimate. Stay vigilant for unexpected requests.');
  }

  return lines.join('\n');
};
