/* ═══════════════════════════════════════════════
   engine.js — Shared AI Analysis Engine
   Used by url-detection.html, scam-detection.html & call-detection.html
   ═══════════════════════════════════════════════ */

'use strict';

const charts = {};

function destroyChart(id) {
  if (charts[id]) { charts[id].destroy(); delete charts[id]; }
}
function destroyAllCharts() {
  Object.keys(charts).forEach(destroyChart);
}

/* ════════════════════════════
   URL ANALYSIS ENGINE
   ════════════════════════════ */
function analyzeURL(url) {
  const reasons = [], safeIndicators = [], factors = {};
  const lower = url.toLowerCase();
  let score = 0;

  // Known legit domains
  const legitDomains = ['google.com','microsoft.com','apple.com','amazon.com','paypal.com',
    'facebook.com','twitter.com','github.com','linkedin.com','youtube.com',
    'instagram.com','netflix.com','reddit.com','wikipedia.org','stackoverflow.com',
    'dropbox.com','slack.com','zoom.us','adobe.com','shopify.com'];
  const isKnownLegit = legitDomains.some(d => {
    const host = url.replace(/https?:\/\//,'').split('/')[0].toLowerCase();
    return host === d || host.endsWith('.'+d);
  });
  if (isKnownLegit) {
    safeIndicators.push('Domain matches a globally trusted, well-known service');
    score -= 25; factors['Domain Trust'] = 5;
  } else { factors['Domain Trust'] = 45; }

  // Typosquatting
  const typos = [
    { p:/paypa1|paypai|payp4l/i, m:'Typosquatting of "PayPal" detected' },
    { p:/g00gle|g0ogle|goog1e/i, m:'Typosquatting of "Google" detected' },
    { p:/micros0ft|rnicrosoft|micosoft/i, m:'Typosquatting of "Microsoft" detected' },
    { p:/arnazon|amaz0n|amazn\.co/i, m:'Typosquatting of "Amazon" detected' },
    { p:/app1e\.com|appl3\.com/i, m:'Typosquatting of "Apple" detected' },
    { p:/faceb00k|facbook|facebok/i, m:'Typosquatting of "Facebook" detected' },
    { p:/netfl1x|netfilx/i, m:'Typosquatting of "Netflix" detected' },
  ];
  typos.forEach(({ p, m }) => {
    if (p.test(url)) { reasons.push({ icon:'⚠️', text: m }); score += 35; }
  });

  // IP-based URL
  if (/https?:\/\/\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/.test(url)) {
    reasons.push({ icon:'🚨', text:'Raw IP address used instead of a domain — strong phishing indicator' });
    score += 40; factors['IP Address'] = 95;
  } else { factors['IP Address'] = 5; }

  // HTTPS
  if (url.startsWith('https://')) {
    safeIndicators.push('Uses HTTPS — encrypted and secure connection');
    score -= 5; factors['SSL/HTTPS'] = 10;
  } else {
    reasons.push({ icon:'🔓', text:'No HTTPS encryption — credentials sent in plain text (HTTP)' });
    score += 18; factors['SSL/HTTPS'] = 78;
  }

  // URL length
  if (url.length > 120) {
    reasons.push({ icon:'📏', text:`Extremely long URL (${url.length} chars) — commonly used to hide the real destination` });
    score += 15; factors['URL Length'] = Math.min(url.length / 1.5, 85);
  } else if (url.length > 80) {
    score += 8; factors['URL Length'] = 50;
  } else { factors['URL Length'] = 12; }

  // Suspicious TLD
  const badTLDs = ['.xyz','.tk','.ml','.ga','.cf','.click','.loan','.top','.win','.vip','.pw','.cc','.su','.buzz'];
  const hasBadTLD = badTLDs.some(t => lower.includes(t));
  if (hasBadTLD) {
    reasons.push({ icon:'🌐', text:'Suspicious top-level domain — frequently used for free spam/phishing domains' });
    score += 28; factors['TLD Risk'] = 85;
  } else { factors['TLD Risk'] = 12; }

  // Subdomain depth
  const domainPart = url.replace(/https?:\/\//,'').split('/')[0];
  const subCount = (domainPart.match(/\./g)||[]).length;
  if (subCount >= 4) {
    reasons.push({ icon:'🕸️', text:`${subCount} subdomain levels — extreme depth used to disguise malicious domains` });
    score += 22; factors['Subdomain Depth'] = Math.min(subCount * 20, 90);
  } else if (subCount === 3) {
    reasons.push({ icon:'🕸️', text:'Multiple subdomains detected — common in phishing URLs to mimic legitimate sites' });
    score += 12; factors['Subdomain Depth'] = 55;
  } else { factors['Subdomain Depth'] = 15; }

  // Phishing keywords
  const phishKW = ['login','signin','sign-in','account','verify','secure','update','confirm',
    'banking','password','credential','wallet','suspended','unlock','recover','authenticate',
    'validate','reactivate','billing','invoice-overdue'];
  const foundKW = phishKW.filter(k => lower.includes(k));
  if (foundKW.length > 0) {
    reasons.push({ icon:'🎣', text:`Phishing keywords in path/query: "${foundKW.slice(0,3).join('", "')}"` });
    score += foundKW.length * 7; factors['Keyword Risk'] = Math.min(foundKW.length * 18, 90);
  } else { factors['Keyword Risk'] = 5; }

  // URL shortener
  const shorteners = ['bit.ly','tinyurl','t.co','goo.gl','ow.ly','short.link','rb.gy','cutt.ly','is.gd','shorte.st','lnkd.in'];
  if (shorteners.some(s => lower.includes(s))) {
    reasons.push({ icon:'🔗', text:'URL shortener detected — hides the true destination until clicked' });
    score += 22; factors['Obfuscation'] = 78;
  } else { factors['Obfuscation'] = 8; }

  // Open redirect
  if (/[?&](redirect|url|next|goto|return|redir|forward)=/i.test(url)) {
    reasons.push({ icon:'↪️', text:'Open redirect parameter found — may silently redirect victim to a malicious site' });
    score += 18;
  }

  // @ in URL
  if (url.includes('@')) {
    reasons.push({ icon:'🚩', text:'"@" symbol in URL — browsers treat everything before it as fake credentials' });
    score += 32;
  }

  // Excessive hyphens
  const hyphens = (domainPart.match(/-/g)||[]).length;
  if (hyphens > 4) {
    reasons.push({ icon:'➖', text:`${hyphens} hyphens in domain — classic brand-spoofing technique` });
    score += 12;
  }

  // Numbers in domain (newly registered pattern)
  if (/\d{4,}/.test(domainPart)) {
    reasons.push({ icon:'📅', text:'Numeric pattern in domain — suggests auto-generated or newly registered domain' });
    score += 14; factors['Domain Age'] = 75;
  } else { factors['Domain Age'] = 18; }

  // Double extension
  if (/\.(php|asp|aspx|jsp)\.html?/i.test(url)) {
    reasons.push({ icon:'🔄', text:'Double file extension trick — used to disguise executable/malicious files' });
    score += 20;
  }

  // Safe indicators
  if (url.startsWith('https://') && subCount < 2 && !hasBadTLD) {
    safeIndicators.push('Clean, simple domain structure');
  }
  if (!hasBadTLD && !isKnownLegit) safeIndicators.push('Reputable top-level domain extension');
  if (foundKW.length === 0) safeIndicators.push('No phishing-related keywords in URL path');
  if (subCount < 2) safeIndicators.push('Normal subdomain depth — not over-structured');
  if (!shorteners.some(s => lower.includes(s))) safeIndicators.push('No URL shortener detected — destination is visible');

  score = Math.max(2, Math.min(99, score));
  return { score, reasons, safeIndicators, factors };
}

/* ════════════════════════════
   SCAM MESSAGE NLP ENGINE
   ════════════════════════════ */
function analyzeScamMessage(text) {
  const reasons = [], safeIndicators = [], factors = {};
  const lower = text.toLowerCase();
  let score = 0;

  // Urgency
  const urgency = ['act now','immediately','urgent','limited time','expires today','last chance',
    'don\'t delay','respond now','final notice','deadline','hurry','within 24 hours',
    'within 48 hours','account will be closed','act immediately','time sensitive',
    'expires in','limited offer','response required'];
  const foundUrg = urgency.filter(p => lower.includes(p));
  if (foundUrg.length > 0) {
    reasons.push({ icon:'⏰', text:`High urgency language detected: "${foundUrg.slice(0,2).join('", "')}"` });
    score += foundUrg.length * 8; factors['Urgency'] = Math.min(foundUrg.length * 22, 95);
  } else { factors['Urgency'] = 8; }

  // Financial lures
  const financial = ['won','winner','prize','lottery','jackpot','reward','cash','free money',
    'transfer funds','million','inheritance','unclaimed','bank transfer','wire transfer',
    'bitcoin','crypto','investment opportunity','double your','guaranteed income',
    'claim your','selected winner','congratulations you'];
  const foundFin = financial.filter(p => lower.includes(p));
  if (foundFin.length > 0) {
    reasons.push({ icon:'💰', text:`Financial lure language: "${foundFin.slice(0,3).join('", "')}"` });
    score += foundFin.length * 9; factors['Financial Lure'] = Math.min(foundFin.length * 26, 95);
  } else { factors['Financial Lure'] = 5; }

  // Impersonation
  const impersonate = ['dear customer','dear user','dear account holder','valued customer',
    'irs','federal bureau','social security administration','government','bank of america',
    'chase bank','your bank','paypal team','amazon security','microsoft security',
    'apple support','technical support','tax authority','customs department','apple inc',
    'google security','netflix billing','amazon prime'];
  const foundImp = impersonate.filter(p => lower.includes(p));
  if (foundImp.length > 0) {
    reasons.push({ icon:'🎭', text:`Impersonation pattern: "${foundImp.slice(0,2).join('", "')}"` });
    score += foundImp.length * 11; factors['Impersonation'] = Math.min(foundImp.length * 30, 95);
  } else { factors['Impersonation'] = 10; }

  // Data harvesting
  const harvest = ['confirm your password','enter your password','verify your account',
    'social security number','credit card number','card details','cvv','pin number',
    'date of birth','mother\'s maiden name','security question','banking details',
    'provide your','send us your','update your billing','account number','sort code',
    'full name and address'];
  const foundHarv = harvest.filter(p => lower.includes(p));
  if (foundHarv.length > 0) {
    reasons.push({ icon:'🕵️', text:`Credential/data harvesting attempt: "${foundHarv.slice(0,2).join('", "')}"` });
    score += foundHarv.length * 16; factors['Data Harvesting'] = Math.min(foundHarv.length * 40, 96);
  } else { factors['Data Harvesting'] = 5; }

  // Links
  const hasShortLinks = /bit\.ly|tinyurl|goo\.gl|t\.co|ow\.ly|rb\.gy|cutt\.ly|is\.gd/i.test(text);
  const hasLinks = /https?:\/\/\S+/.test(text);
  const hasSuspLinks = /http:\/\//.test(text);
  if (hasShortLinks) {
    reasons.push({ icon:'🔗', text:'Shortened/obfuscated links embedded — destination is hidden before clicking' });
    score += 22; factors['Embedded Links'] = 82;
  } else if (hasSuspLinks) {
    reasons.push({ icon:'🔗', text:'Unencrypted HTTP link found — avoid clicking' });
    score += 14; factors['Embedded Links'] = 60;
  } else if (hasLinks) {
    score += 8; factors['Embedded Links'] = 35;
  } else { factors['Embedded Links'] = 5; }

  // Fear/threats
  const threats = ['account suspended','account will be closed','legal action','arrest',
    'your account has been compromised','unauthorized access','failure to respond',
    'penalty','fine','lawsuit','warrant','you owe','debt','overdue','criminal charges'];
  const foundThreats = threats.filter(p => lower.includes(p));
  if (foundThreats.length > 0) {
    reasons.push({ icon:'😰', text:`Fear/threat tactics: "${foundThreats.slice(0,2).join('", "')}"` });
    score += foundThreats.length * 11; factors['Fear Tactics'] = Math.min(foundThreats.length * 30, 93);
  } else { factors['Fear Tactics'] = 5; }

  // Grammar signals
  const grammar = ['kindly','revert back','do the needful','please to','been selected as','your cooperation',
    'attached herewith','as per your request','i am contacting','my name is mr','dear friend'];
  const foundGram = grammar.filter(g => lower.includes(g));
  if (foundGram.length > 0) {
    reasons.push({ icon:'✏️', text:`Grammar patterns common in scam templates: "${foundGram.slice(0,2).join('", "')}"` });
    score += foundGram.length * 7; factors['Grammar Signals'] = Math.min(foundGram.length * 25, 70);
  } else { factors['Grammar Signals'] = 8; }

  // ALL CAPS words
  const capsWords = text.match(/\b[A-Z]{4,}\b/g) || [];
  if (capsWords.length >= 3) {
    reasons.push({ icon:'📢', text:`${capsWords.length} ALL-CAPS words detected — used to create fake urgency` });
    score += Math.min(capsWords.length * 3, 18);
  }

  // Exclamation marks
  const excl = (text.match(/!/g) || []).length;
  if (excl >= 3) {
    reasons.push({ icon:'❗', text:`${excl} exclamation marks — over-emphasis typical in scam messages` });
    score += Math.min(excl * 2, 12);
  }

  // Safe signals
  if (score < 25) {
    safeIndicators.push('No urgency pressure language detected');
    safeIndicators.push('No financial lure or prize claim found');
    safeIndicators.push('No credential harvesting phrases present');
    safeIndicators.push('Tone appears neutral and informational');
    if (!hasLinks) safeIndicators.push('No suspicious links embedded in message');
  } else if (score < 50) {
    safeIndicators.push('Some neutral language patterns present');
    if (!hasShortLinks) safeIndicators.push('No obfuscated/shortened URL detected');
    if (foundFin.length === 0) safeIndicators.push('No financial bait language detected');
  }

  score = Math.max(2, Math.min(99, score));
  return { score, reasons, safeIndicators, factors };
}

/* ════════════════════════════
   CALL RECORDING / VISHING ENGINE
   ════════════════════════════ */
function analyzeCallScam({ transcript = '', audioMetrics = null, callerNumber = '', callDirection = 'inbound', fileName = '' } = {}) {
  const reasons = [], safeIndicators = [], factors = {};
  const highlights = [];
  const text = (transcript || '').trim();
  const lower = text.toLowerCase();
  let score = 0;

  function findMatches(list) {
    return list.filter(p => lower.includes(p));
  }

  function addHighlights(phrases, category) {
    phrases.forEach(p => {
      if (!highlights.some(h => h.phrase === p)) {
        highlights.push({ phrase: p, category });
      }
    });
  }

  if (text.length > 0) {
    // 1. OTP / Credential / Sensitive Info Harvesting
    const otpPhrases = [
      'otp', 'one time password', 'one-time password', 'verification code', 'security code',
      'six digit code', '6 digit code', '6-digit code', '4 digit code', 'read me the code',
      'tell me the code', 'share the code', 'cvv', 'pin number', 'atm pin', 'upi pin',
      'card number', 'credit card', 'debit card', 'expiry date', 'account number',
      'routing number', 'social security', 'ssn', 'aadhaar', 'aadhar', 'pan number',
      'pan card', 'password', 'net banking', 'internet banking', 'login details',
      'date of birth', 'mother\'s maiden name'
    ];
    const foundOtp = findMatches(otpPhrases);
    if (foundOtp.length > 0) {
      reasons.push({
        icon: '🔐',
        text: `Sensitive data or OTP requested during call: "${foundOtp.slice(0, 3).join('", "')}" — legitimate banks & officials never ask for this over a call`
      });
      score += Math.min(foundOtp.length * 18, 48);
      factors['OTP / Credentials'] = Math.min(foundOtp.length * 36, 98);
      addHighlights(foundOtp, 'danger');
    } else {
      factors['OTP / Credentials'] = 5;
    }

    // 2. Remote Access / Screen-share / Malicious App Requests
    const remotePhrases = [
      'anydesk', 'teamviewer', 'quicksupport', 'quick support', 'rustdesk', 'ultraviewer',
      'remote access', 'remote control', 'share your screen', 'screen share',
      'download this app', 'download an app', 'install this app', 'install an app',
      'apk file', 'allow access', 'grant access', 'control your phone', 'control your computer'
    ];
    const foundRemote = findMatches(remotePhrases);
    if (foundRemote.length > 0) {
      reasons.push({
        icon: '📲',
        text: `Remote-access or app-install request detected: "${foundRemote.slice(0, 2).join('", "')}" — classic tech-support & bank takeover tactic`
      });
      score += Math.min(foundRemote.length * 24, 48);
      factors['Remote Access'] = Math.min(foundRemote.length * 46, 98);
      addHighlights(foundRemote, 'danger');
    } else {
      factors['Remote Access'] = 5;
    }

    // 3. Authority / Brand Impersonation
    const impersonatePhrases = [
      'police', 'cyber crime', 'cyber cell', 'cbi', 'ncb', 'narcotics', 'customs',
      'fbi', 'irs', 'tax department', 'income tax', 'social security administration',
      'reserve bank', 'rbi', 'state bank', 'sbi', 'hdfc', 'icici', 'axis bank',
      'bank of america', 'chase bank', 'wells fargo', 'citibank', 'fraud department',
      'security department', 'kyc department', 'microsoft support', 'apple support',
      'amazon support', 'fedex', 'dhl', 'courier', 'supreme court', 'high court',
      'digital arrest', 'arrest warrant', 'government official', 'telecom department', 'trai'
    ];
    const foundImp = findMatches(impersonatePhrases);
    if (foundImp.length > 0) {
      reasons.push({
        icon: '🎭',
        text: `High-value authority or brand impersonation: "${foundImp.slice(0, 3).join('", "')}" — scammers pose as trusted agencies to build fear and credibility`
      });
      score += Math.min(foundImp.length * 10, 28);
      factors['Impersonation'] = Math.min(foundImp.length * 28, 95);
      addHighlights(foundImp, 'warn');
    } else {
      factors['Impersonation'] = 8;
    }

    // 4. Urgency, Secrecy & Fear / Threat Tactics
    const urgencyThreatPhrases = [
      'do not hang up', 'don\'t hang up', 'stay on the line', 'do not disconnect',
      'don\'t disconnect', 'do not tell anyone', 'don\'t tell anyone', 'keep this confidential',
      'tell no one', 'lock yourself', 'video call', 'stay on video', 'digital arrest',
      'arrest', 'warrant', 'money laundering', 'illegal parcel', 'drugs found', 'drugs in your',
      'case registered', 'fir registered', 'legal action', 'police station', 'court order',
      'account blocked', 'account frozen', 'account suspended', 'sim blocked',
      'number will be disconnected', 'will be deactivated', 'within 1 hour', 'within 2 hours',
      'within 24 hours', 'immediately', 'right now', 'urgent', 'final warning', 'last warning',
      'compromised', 'unauthorized transaction', 'suspicious transaction', 'penalty', 'jail'
    ];
    const foundUrg = findMatches(urgencyThreatPhrases);
    if (foundUrg.length > 0) {
      reasons.push({
        icon: '😰',
        text: `Pressure, secrecy, or fear tactics detected: "${foundUrg.slice(0, 3).join('", "')}" — designed to panic you into complying without verifying`
      });
      score += Math.min(foundUrg.length * 9, 32);
      factors['Urgency & Fear'] = Math.min(foundUrg.length * 24, 96);
      addHighlights(foundUrg, 'danger');
    } else {
      factors['Urgency & Fear'] = 6;
    }

    // 5. Payment / Gift Cards / Crypto / Safe-Account Transfer
    const paymentPhrases = [
      'gift card', 'google play', 'itunes', 'apple card', 'steam card',
      'wire transfer', 'bank transfer', 'transfer money', 'transfer the amount',
      'safe account', 'secure account', 'verification fee', 'security deposit',
      'processing fee', 'release fee', 'customs fee', 'settlement amount', 'bail amount',
      'upi', 'neft', 'rtgs', 'bitcoin', 'crypto', 'cryptocurrency', 'wallet address',
      'qr code', 'scan the qr', 'pay now', 'send money', 'refund amount', 'extra refund'
    ];
    const foundPay = findMatches(paymentPhrases);
    if (foundPay.length > 0) {
      reasons.push({
        icon: '💸',
        text: `Suspicious payment demand detected: "${foundPay.slice(0, 3).join('", "')}" — irreversible payment methods are a hallmark of phone scams`
      });
      score += Math.min(foundPay.length * 14, 36);
      factors['Payment Demands'] = Math.min(foundPay.length * 34, 96);
      addHighlights(foundPay, 'danger');
    } else {
      factors['Payment Demands'] = 5;
    }

    // 6. Robocall / Automated Script Cues
    const roboPhrases = [
      'press 1', 'press 2', 'press 9', 'press zero', 'press 0',
      'automated message', 'automated call', 'recorded message', 'this is a recorded',
      'to speak with an officer', 'to speak to an agent', 'to cancel press',
      'to confirm press', 'press star', 'press hash'
    ];
    const foundRobo = findMatches(roboPhrases);
    if (foundRobo.length > 0) {
      reasons.push({
        icon: '🤖',
        text: `Automated robocall prompt detected: "${foundRobo.slice(0, 2).join('", "')}" — commonly used for mass vishing outreach`
      });
      score += Math.min(foundRobo.length * 11, 22);
      factors['Robocall Cues'] = Math.min(foundRobo.length * 38, 88);
      addHighlights(foundRobo, 'warn');
    } else {
      factors['Robocall Cues'] = 6;
    }

    // 7. Financial Lure / Lottery / Job / Prize Scams
    const lurePhrases = [
      'won a lottery', 'you have won', 'lucky winner', 'prize money', 'claim your prize',
      'cashback', 'double your money', 'guaranteed return', 'investment opportunity',
      'part time job', 'part-time job', 'work from home', 'easy money', 'commission'
    ];
    const foundLure = findMatches(lurePhrases);
    if (foundLure.length > 0) {
      reasons.push({
        icon: '🎁',
        text: `Financial lure or unsolicited offer: "${foundLure.slice(0, 2).join('", "')}" — unexpected prizes or guaranteed returns signal a scam`
      });
      score += Math.min(foundLure.length * 12, 24);
      factors['Payment Demands'] = Math.max(factors['Payment Demands'], Math.min(foundLure.length * 30, 82));
      addHighlights(foundLure, 'warn');
    }

    // Positive / legitimate context signals (why it might NOT be a scam)
    if (foundOtp.length === 0) {
      safeIndicators.push('Did not ask for any OTP, PIN, CVV, password, or bank account credentials');
    }
    if (foundRemote.length === 0) {
      safeIndicators.push('No request to install remote-access apps (e.g. AnyDesk/TeamViewer) or share your screen');
    }
    if (foundUrg.length === 0) {
      safeIndicators.push('No secrecy demands ("don\'t tell anyone"), threats of arrest, or panic-inducing deadlines');
    }
    if (foundPay.length === 0 && foundLure.length === 0) {
      safeIndicators.push('No demands for gift cards, UPI/wire transfers, crypto, fees, or "safe account" deposits');
    }
    if (foundImp.length === 0) {
      safeIndicators.push('No suspicious impersonation of banks, police, tax agencies, or tech-support teams');
    }
    if (foundRobo.length === 0) {
      safeIndicators.push('No automated robocall menu prompts ("press 1 to speak with an officer")');
    }

    const politeLegitPhrases = [
      'appointment', 'reminder', 'confirmation', 'thank you for calling', 'official website',
      'call us back on', 'during business hours', 'no action needed', 'reply confirm',
      'your order', 'scheduled for', 'clinic', 'doctor', 'dentist', 'customer care hours'
    ];
    const foundLegit = findMatches(politeLegitPhrases);
    if (foundLegit.length > 0 && foundOtp.length === 0 && foundPay.length === 0 && foundRemote.length === 0) {
      safeIndicators.push(`Normal conversational/service context detected ("${foundLegit.slice(0, 2).join('", "')}")`);
      score -= Math.min(foundLegit.length * 6, 15);
    }
  } else {
    // No transcript provided — baseline neutral factors until audio/number checks run
    factors['OTP / Credentials'] = 10;
    factors['Remote Access'] = 10;
    factors['Impersonation'] = 10;
    factors['Urgency & Fear'] = 10;
    factors['Payment Demands'] = 10;
    factors['Robocall Cues'] = 10;
  }

  // 8. Caller Number Heuristics
  const cleanNum = (callerNumber || '').replace(/[^\d+]/g, '');
  if (callerNumber && callerNumber.trim()) {
    const rawNum = callerNumber.trim().toLowerCase();
    if (/unknown|private|blocked|no caller|hidden|restricted/.test(rawNum)) {
      reasons.push({ icon: '📵', text: 'Caller ID is hidden, private, or blocked — frequently used to evade callbacks and blocking' });
      score += 12;
    } else if (/^(\+234|\+233|\+92|\+375|\+229|\+4470|\+882|\+883)/.test(cleanNum)) {
      reasons.push({ icon: '🌍', text: `Unusual international / premium caller prefix (${cleanNum.slice(0, 4)}) — verify whether you expect a call from this region` });
      score += 14;
    } else if (cleanNum.length >= 6 && /^(\+?0+|(\+?1?)(\d)\2{5,})/.test(cleanNum)) {
      reasons.push({ icon: '☎️', text: 'Caller number looks spoofed or contains suspiciously repeated digits' });
      score += 14;
    } else if (/^\+?1?8(00|88|77|66|55|44|33)/.test(cleanNum) || /^1800/.test(cleanNum)) {
      safeIndicators.push('Toll-free formatted number — still verify independently via the organization\'s official website');
    } else if (cleanNum.length >= 7) {
      safeIndicators.push('Caller ID number is visible (not hidden or blocked)');
    }
  }

  // 9. Real Client-Side Audio / Acoustic Analysis (when an audio file is uploaded)
  let audioRisk = 8;
  if (audioMetrics) {
    const { duration, silenceRatio, rmsStdRatio, clippingRatio, peakLevel, sampleRate } = audioMetrics;

    if (duration > 0 && duration < 15) {
      reasons.push({
        icon: '⏱️',
        text: `Very short call recording (${duration.toFixed(1)}s) — typical of automated robocalls or missed-call callback lures`
      });
      score += 8;
      audioRisk += 22;
    } else if (duration >= 20) {
      safeIndicators.push(`Normal call duration (${duration.toFixed(1)}s) consistent with a live conversation`);
    }

    if (silenceRatio > 0.58) {
      reasons.push({
        icon: '🔇',
        text: `High silence / dead-air ratio (${Math.round(silenceRatio * 100)}%) — often seen in VoIP spoofing delays, predictive dialers, or recorded call drops`
      });
      score += 10;
      audioRisk += 26;
    } else if (silenceRatio < 0.04 && duration > 10) {
      reasons.push({
        icon: '🔊',
        text: `Almost no natural pauses (${Math.round(silenceRatio * 100)}% silence) — can indicate loud call-center background noise or an unpaused automated script`
      });
      score += 7;
      audioRisk += 18;
    } else {
      safeIndicators.push(`Natural speech-to-pause balance (${Math.round((1 - silenceRatio) * 100)}% active speech, ${Math.round(silenceRatio * 100)}% pauses)`);
    }

    if (clippingRatio > 0.03) {
      reasons.push({
        icon: '📢',
        text: `Heavy audio clipping detected (${(clippingRatio * 100).toFixed(1)}% saturated samples) — aggressive voice level or low-quality VoIP routing`
      });
      score += 6;
      audioRisk += 18;
    } else {
      safeIndicators.push('Clean audio dynamics with minimal distortion or clipping');
    }

    if (rmsStdRatio < 0.35 && silenceRatio < 0.4 && duration > 8) {
      reasons.push({
        icon: '📈',
        text: 'Very uniform vocal volume/energy — can occur in synthesized/robotic voices or heavily compressed VoIP lines'
      });
      score += 6;
      audioRisk += 16;
    } else if (rmsStdRatio >= 0.45) {
      safeIndicators.push('Natural vocal volume variation typical of human speech');
    }

    if (sampleRate && sampleRate <= 8000 && peakLevel > 0.1) {
      reasons.push({
        icon: '📡',
        text: `Narrowband telephony audio (${sampleRate} Hz) — normal for regular PSTN calls, but also common in spoofed VoIP/robocall relays`
      });
      audioRisk += 10;
    }
  }
  factors['Audio / VoIP Risk'] = Math.min(95, audioRisk);

  // Direction note (minor)
  if (callDirection === 'missed' && text.length === 0) {
    reasons.push({
      icon: '📞',
      text: 'Callback to a missed/unknown call carries higher Wangiri / callback scam risk — verify the number before redialing'
    });
    score += 8;
  }

  // Clamp score accurately
  score = Math.max(text.length > 0 ? 3 : 8, Math.min(99, Math.round(score)));

  // If no audio and no transcript, keep safeIndicators clear about scope
  if (text.length === 0 && audioMetrics) {
    safeIndicators.unshift('Acoustic signal analysis completed locally (add a transcript or use live dictation for spoken-word scam checks)');
  }

  const words = text ? text.split(/\s+/).length : 0;
  const questions = (text.match(/\?/g) || []).length;

  return {
    score,
    reasons,
    safeIndicators,
    factors,
    highlights,
    hasTranscript: text.length > 0,
    hasAudio: Boolean(audioMetrics),
    callStats: {
      duration: audioMetrics ? audioMetrics.duration : 0,
      silencePct: audioMetrics ? Math.round(audioMetrics.silenceRatio * 100) : null,
      words,
      questions,
      redFlags: reasons.length,
      safeSignals: safeIndicators.length
    }
  };
}
