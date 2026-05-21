/**
 * SMail Scam Detection Engine
 * 
 * Analyzes emails for phishing, scam, and spam indicators using
 * heuristic pattern matching, keyword analysis, and sender reputation checks.
 */

// =========== SCAM INDICATOR PATTERNS ===========

// Urgency / pressure phrases
const URGENCY_PHRASES = [
  'act now', 'act immediately', 'action required', 'urgent action',
  'immediate action', 'respond immediately', 'expires today',
  'last chance', 'final warning', 'final notice', 'account suspended',
  'account will be closed', 'account will be terminated', 'account locked',
  'account compromised', 'unauthorized access', 'suspicious activity',
  'verify immediately', 'confirm your identity', 'verify your account',
  'within 24 hours', 'within 48 hours', 'limited time',
  'don\'t delay', 'do not ignore', 'failure to respond',
  'your account has been', 'we noticed unusual', 'security alert',
  'important security', 'password expired', 'password reset required'
];

// Financial / money scam phrases
const FINANCIAL_PHRASES = [
  'you have won', 'you\'ve won', 'congratulations you won',
  'claim your prize', 'lottery winner', 'sweepstakes',
  'inheritance', 'beneficiary', 'million dollars', 'million usd',
  'money transfer', 'wire transfer', 'western union',
  'bitcoin', 'cryptocurrency wallet', 'invest now',
  'guaranteed returns', 'risk free', 'double your money',
  'make money fast', 'earn from home', 'work from home opportunity',
  'nigerian prince', 'foreign government', 'unclaimed funds',
  'bank of africa', 'central bank', 'release the funds',
  'processing fee', 'advance fee', 'small fee',
  'send money', 'gift card', 'gift cards', 'itunes card',
  'google play card', 'amazon gift', 'prepaid card',
  'tax refund', 'irs refund', 'government grant',
  'free money', 'no cost', 'credit card required'
];

// Phishing / credential harvest phrases
const PHISHING_PHRASES = [
  'click here to verify', 'click here to confirm',
  'click the link below', 'click below',
  'update your information', 'update your details',
  'update your payment', 'update billing',
  'confirm your account', 'confirm your details',
  'enter your password', 'enter your credentials',
  'login to your account', 'log in here',
  'social security number', 'ssn', 'credit card number',
  'bank account number', 'routing number',
  'dear customer', 'dear user', 'dear valued customer',
  'dear account holder', 'dear sir/madam',
  'we need to verify', 'verification required',
  'your account was accessed', 'unusual sign-in',
  'reset your password now'
];

// Threat / blackmail phrases
const THREAT_PHRASES = [
  'i have your password', 'i know your password',
  'i hacked your', 'i recorded you', 'webcam',
  'compromising video', 'embarrassing video',
  'send bitcoin', 'pay ransom', 'ransom',
  'expose you', 'share with your contacts',
  'legal action', 'lawsuit', 'arrested',
  'warrant', 'subpoena', 'court order',
  'fbi', 'interpol', 'police report'
];

// Known scam sender patterns
const SUSPICIOUS_SENDER_PATTERNS = [
  /noreply.*@(?!google|apple|microsoft|amazon|paypal|github|facebook|twitter|linkedin|netflix)/i,
  /support@(?!google|apple|microsoft|amazon|paypal|github|facebook|twitter|linkedin|netflix)\S+/i,
  /security@(?!google|apple|microsoft|amazon|paypal|github|facebook|twitter|linkedin|netflix)\S+/i,
  /\d{5,}@/,                          // lots of numbers in email
  /[a-z]{15,}@/,                      // very long random-looking username
  /@.*\.(tk|ml|ga|cf|gq|xyz|top|buzz|club|work|click|link|info|online|site|website|space|pw|cc)\b/i,
  /@.*-.*-.*\./,                       // multiple hyphens in domain
];

// Trusted domain whitelist (won't trigger sender-based warnings)
const TRUSTED_DOMAINS = [
  'google.com', 'gmail.com', 'googlemail.com',
  'microsoft.com', 'outlook.com', 'hotmail.com', 'live.com',
  'apple.com', 'icloud.com',
  'amazon.com', 'amazon.in',
  'paypal.com',
  'github.com',
  'facebook.com', 'meta.com',
  'twitter.com', 'x.com',
  'linkedin.com',
  'netflix.com',
  'adobe.com',
  'dropbox.com',
  'zoom.us',
  'slack.com',
  'notion.so',
  'coursera.org',
  'udemy.com',
  'kiit.ac.in',
  'unstop.com',
  'kaggle.com',
  'hcltech.com',
  'edu', // .edu domains generally trusted
];

// Suspicious URL patterns in email body
const SUSPICIOUS_URL_PATTERNS = [
  /https?:\/\/\d+\.\d+\.\d+\.\d+/gi,           // IP address URLs
  /https?:\/\/bit\.ly\//gi,                       // URL shorteners
  /https?:\/\/tinyurl\.com\//gi,
  /https?:\/\/t\.co\//gi,
  /https?:\/\/goo\.gl\//gi,
  /https?:\/\/is\.gd\//gi,
  /https?:\/\/rb\.gy\//gi,
  /https?:\/\/[^\/]*\.tk\b/gi,                   // suspicious TLDs
  /https?:\/\/[^\/]*\.ml\b/gi,
  /https?:\/\/[^\/]*\.ga\b/gi,
  /https?:\/\/[^\/]*\.cf\b/gi,
  /https?:\/\/[^\/]*\.xyz\b/gi,
  /https?:\/\/[^\/]*\.buzz\b/gi,
  /https?:\/\/[^\/]*\.click\b/gi,
  /data:text\/html/gi,                             // data URI phishing
];

// Display-name spoofing patterns (display name doesn't match email domain)
const SPOOFED_BRANDS = [
  { name: 'paypal', legit: ['paypal.com'] },
  { name: 'apple', legit: ['apple.com', 'icloud.com'] },
  { name: 'microsoft', legit: ['microsoft.com', 'outlook.com', 'hotmail.com', 'live.com'] },
  { name: 'google', legit: ['google.com', 'gmail.com', 'googlemail.com'] },
  { name: 'amazon', legit: ['amazon.com', 'amazon.in', 'amazon.co.uk'] },
  { name: 'netflix', legit: ['netflix.com'] },
  { name: 'facebook', legit: ['facebook.com', 'facebookmail.com', 'meta.com'] },
  { name: 'instagram', legit: ['instagram.com', 'facebookmail.com'] },
  { name: 'whatsapp', legit: ['whatsapp.com'] },
  { name: 'bank of america', legit: ['bankofamerica.com', 'boa.com'] },
  { name: 'chase', legit: ['chase.com', 'jpmorgan.com'] },
  { name: 'wells fargo', legit: ['wellsfargo.com'] },
  { name: 'citibank', legit: ['citi.com', 'citibank.com'] },
];


// =========== ANALYSIS FUNCTIONS ===========

/**
 * Extract the domain from an email "From" header value
 * e.g., "John <john@example.com>" → "example.com"
 */
function extractDomain(from) {
  const match = (from || '').match(/@([a-zA-Z0-9.-]+)/);
  return match ? match[1].toLowerCase() : '';
}

/**
 * Extract just the email address from a From header
 */
function extractEmail(from) {
  const match = (from || '').match(/<([^>]+)>/);
  return match ? match[1].toLowerCase() : (from || '').toLowerCase().trim();
}

/**
 * Check if a domain is in the trusted list
 */
function isTrustedDomain(domain) {
  return TRUSTED_DOMAINS.some(trusted => {
    if (trusted.startsWith('.')) {
      return domain.endsWith(trusted);
    }
    return domain === trusted || domain.endsWith('.' + trusted);
  });
}

/**
 * Count how many phrases from a list appear in the text
 */
function countPhraseMatches(text, phrases) {
  const lower = text.toLowerCase();
  const matches = [];
  for (const phrase of phrases) {
    if (lower.includes(phrase.toLowerCase())) {
      matches.push(phrase);
    }
  }
  return matches;
}

/**
 * Check for display-name spoofing
 */
function checkBrandSpoofing(from) {
  const domain = extractDomain(from);
  const displayName = (from || '').replace(/<.*>/g, '').toLowerCase().trim();
  const warnings = [];

  for (const brand of SPOOFED_BRANDS) {
    if (displayName.includes(brand.name)) {
      const isLegit = brand.legit.some(d => domain === d || domain.endsWith('.' + d));
      if (!isLegit && domain) {
        warnings.push(`Display name contains "${brand.name}" but sent from ${domain}`);
      }
    }
  }

  return warnings;
}

/**
 * Check for suspicious URL patterns in the email body
 */
function checkSuspiciousUrls(body) {
  const warnings = [];
  for (const pattern of SUSPICIOUS_URL_PATTERNS) {
    const matches = body.match(pattern);
    if (matches) {
      warnings.push(`Contains suspicious URL: ${matches[0].substring(0, 60)}...`);
    }
  }

  // Check for mismatched anchor text vs href (common phishing technique)
  const linkMismatches = body.match(/<a[^>]+href=["']([^"']+)["'][^>]*>([^<]+)<\/a>/gi);
  if (linkMismatches) {
    for (const link of linkMismatches) {
      const hrefMatch = link.match(/href=["']([^"']+)["']/i);
      const textMatch = link.match(/>([^<]+)</);
      if (hrefMatch && textMatch) {
        const href = hrefMatch[1].toLowerCase();
        const text = textMatch[1].toLowerCase().trim();
        // If text looks like a URL but doesn't match the href
        if (text.includes('http') || text.includes('.com') || text.includes('.org')) {
          const hrefDomain = extractDomain('@' + (href.match(/\/\/([^\/]+)/)?.[1] || ''));
          const textDomain = extractDomain('@' + (text.match(/(?:https?:\/\/)?([^\/\s]+)/)?.[1] || ''));
          if (hrefDomain && textDomain && hrefDomain !== textDomain) {
            warnings.push(`Link text shows "${textDomain}" but actually goes to "${hrefDomain}"`);
          }
        }
      }
    }
  }

  return warnings;
}

/**
 * Check sender email patterns
 */
function checkSenderPatterns(from) {
  const email = extractEmail(from);
  const domain = extractDomain(from);
  const warnings = [];

  if (isTrustedDomain(domain)) return warnings;

  for (const pattern of SUSPICIOUS_SENDER_PATTERNS) {
    if (pattern.test(email) || pattern.test(from)) {
      warnings.push(`Sender pattern is suspicious: ${email}`);
      break; // one warning is enough
    }
  }

  return warnings;
}

/**
 * Check for excessive capitalization (SHOUTING)
 */
function checkCapitalization(subject, body) {
  const warnings = [];
  const subjectUpper = (subject || '').replace(/[^A-Za-z]/g, '');
  if (subjectUpper.length > 5) {
    const upperRatio = (subjectUpper.match(/[A-Z]/g) || []).length / subjectUpper.length;
    if (upperRatio > 0.7) {
      warnings.push('Subject line uses excessive CAPITALIZATION');
    }
  }
  return warnings;
}

/**
 * Check for grammar/spelling red flags common in scams
 */
function checkGrammarRedFlags(text) {
  const redFlags = [
    /kindly\s+(do|click|send|provide|verify|confirm|respond)/i,
    /dear\s+(sir|madam|customer|user|friend|beneficiary)/i,
    /i am\s+(mr|mrs|dr|prince|barrister|attorney)/i,
    /with due respect/i,
    /your humble/i,
    /God bless/i,
    /please revert/i,
    /do the needful/i,
    /yours faithfully/i,
    /i got your (email|contact|address)/i,
  ];

  const warnings = [];
  for (const flag of redFlags) {
    if (flag.test(text)) {
      warnings.push('Contains common scam language patterns');
      break;
    }
  }
  return warnings;
}


// =========== MAIN SCAN FUNCTION ===========

/**
 * Analyze an email for scam indicators.
 * 
 * Returns: {
 *   score: 0-100 (0 = safe, 100 = definitely scam),
 *   level: 'safe' | 'low' | 'medium' | 'high' | 'critical',
 *   summary: string,
 *   indicators: [{ category, severity, detail }],
 *   recommendations: string[]
 * }
 */
function analyzeEmail(email) {
  const from = email.from || '';
  const subject = email.subject || '';
  const body = email.body || '';
  const bodyHtml = email.bodyHtml || '';
  const fullText = `${subject} ${body}`;

  const indicators = [];
  let score = 0;

  // 1. Urgency analysis
  const urgencyMatches = countPhraseMatches(fullText, URGENCY_PHRASES);
  if (urgencyMatches.length > 0) {
    const severity = urgencyMatches.length >= 3 ? 'high' : urgencyMatches.length >= 2 ? 'medium' : 'low';
    const points = urgencyMatches.length >= 3 ? 25 : urgencyMatches.length >= 2 ? 15 : 8;
    score += points;
    indicators.push({
      category: 'Urgency Tactics',
      severity,
      icon: 'warning',
      detail: `Uses pressure language: "${urgencyMatches.slice(0, 3).join('", "')}"`
    });
  }

  // 2. Financial scam phrases
  const financialMatches = countPhraseMatches(fullText, FINANCIAL_PHRASES);
  if (financialMatches.length > 0) {
    const severity = financialMatches.length >= 3 ? 'high' : financialMatches.length >= 2 ? 'medium' : 'low';
    const points = financialMatches.length >= 3 ? 30 : financialMatches.length >= 2 ? 20 : 10;
    score += points;
    indicators.push({
      category: 'Financial Scam Signals',
      severity,
      icon: 'attach_money',
      detail: `Contains financial lure: "${financialMatches.slice(0, 3).join('", "')}"`
    });
  }

  // 3. Phishing phrases
  const phishingMatches = countPhraseMatches(fullText, PHISHING_PHRASES);
  if (phishingMatches.length > 0) {
    const severity = phishingMatches.length >= 3 ? 'high' : phishingMatches.length >= 2 ? 'medium' : 'low';
    const points = phishingMatches.length >= 3 ? 30 : phishingMatches.length >= 2 ? 18 : 10;
    score += points;
    indicators.push({
      category: 'Phishing Indicators',
      severity,
      icon: 'phishing',
      detail: `Credential harvesting language: "${phishingMatches.slice(0, 3).join('", "')}"`
    });
  }

  // 4. Threat/blackmail
  const threatMatches = countPhraseMatches(fullText, THREAT_PHRASES);
  if (threatMatches.length > 0) {
    score += 35;
    indicators.push({
      category: 'Threats / Blackmail',
      severity: 'high',
      icon: 'gpp_bad',
      detail: `Contains threatening language: "${threatMatches.slice(0, 2).join('", "')}"`
    });
  }

  // 5. Sender analysis
  const senderWarnings = checkSenderPatterns(from);
  if (senderWarnings.length > 0) {
    score += 12;
    indicators.push({
      category: 'Suspicious Sender',
      severity: 'medium',
      icon: 'person_off',
      detail: senderWarnings[0]
    });
  }

  // 6. Brand spoofing
  const spoofWarnings = checkBrandSpoofing(from);
  if (spoofWarnings.length > 0) {
    score += 25;
    indicators.push({
      category: 'Brand Impersonation',
      severity: 'high',
      icon: 'masks',
      detail: spoofWarnings[0]
    });
  }

  // 7. Suspicious URLs
  const urlWarnings = checkSuspiciousUrls(bodyHtml || body);
  if (urlWarnings.length > 0) {
    const points = urlWarnings.length >= 2 ? 20 : 12;
    score += points;
    indicators.push({
      category: 'Risky Links',
      severity: urlWarnings.length >= 2 ? 'high' : 'medium',
      icon: 'link_off',
      detail: urlWarnings[0]
    });
  }

  // 8. Capitalization
  const capWarnings = checkCapitalization(subject, body);
  if (capWarnings.length > 0) {
    score += 5;
    indicators.push({
      category: 'Formatting',
      severity: 'low',
      icon: 'text_fields',
      detail: capWarnings[0]
    });
  }

  // 9. Grammar red flags
  const grammarWarnings = checkGrammarRedFlags(fullText);
  if (grammarWarnings.length > 0) {
    score += 10;
    indicators.push({
      category: 'Language Patterns',
      severity: 'medium',
      icon: 'translate',
      detail: grammarWarnings[0]
    });
  }

  // 10. Attachments in body (mentions of .exe, .zip, .scr, etc.)
  const dangerousExtensions = /\.(exe|scr|bat|cmd|vbs|js|wsf|pif|msi|jar|ps1|reg)\b/gi;
  const extMatches = fullText.match(dangerousExtensions);
  if (extMatches) {
    score += 15;
    indicators.push({
      category: 'Dangerous Attachments',
      severity: 'high',
      icon: 'attach_file',
      detail: `References potentially dangerous file types: ${[...new Set(extMatches)].join(', ')}`
    });
  }

  // Cap score at 100
  score = Math.min(score, 100);

  // Determine level
  let level, summary;
  if (score >= 70) {
    level = 'critical';
    summary = 'This email is very likely a scam or phishing attempt. Do not click links or provide personal information.';
  } else if (score >= 45) {
    level = 'high';
    summary = 'This email shows multiple scam indicators. Exercise extreme caution.';
  } else if (score >= 25) {
    level = 'medium';
    summary = 'This email has some suspicious characteristics. Verify the sender before taking action.';
  } else if (score >= 10) {
    level = 'low';
    summary = 'Minor concerns detected. This email is likely safe but stay cautious.';
  } else {
    level = 'safe';
    summary = 'No significant scam indicators detected.';
  }

  // Build recommendations
  const recommendations = [];
  if (score >= 25) {
    recommendations.push('Do not click any links in this email');
    recommendations.push('Do not download or open any attachments');
    recommendations.push('Do not reply with personal or financial information');
  }
  if (spoofWarnings.length > 0) {
    recommendations.push('Verify the sender\'s email address carefully — the display name may be spoofed');
  }
  if (financialMatches.length > 0) {
    recommendations.push('Never send money or gift cards to unknown contacts');
  }
  if (phishingMatches.length > 0) {
    recommendations.push('Go to the official website directly instead of clicking email links');
  }
  if (threatMatches.length > 0) {
    recommendations.push('Do not respond to threats — report this email as spam');
  }
  if (score >= 45) {
    recommendations.push('Report this email as phishing/spam');
    recommendations.push('Delete this email and block the sender');
  }

  return {
    score,
    level,
    summary,
    indicators,
    recommendations,
    scannedAt: new Date().toISOString()
  };
}

module.exports = { analyzeEmail };
