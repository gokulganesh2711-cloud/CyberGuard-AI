/* ══════════════════════════════════════════
   CyberGuard AI — app.js
   AI/ML/NLP Simulation Engine + UI Logic
   ══════════════════════════════════════════ */

'use strict';

/* ─── State ─── */
const State = {
  currentMode: 'url',
  currentSection: 'detect',
  lastResult: null,
  analyses: [],
  communityReports: [],
  adminReports: { pending: [], verified: [], dismissed: [] },
  adminLoggedIn: false,
  charts: {}
};

/* ─── Init ─── */
document.addEventListener('DOMContentLoaded', () => {
  createParticles();
  initCharCounters();
  initDashboardCharts();
});

/* ══════════════════════════════
   NAVIGATION
   ══════════════════════════════ */
function showSection(id) {
  document.querySelectorAll('.section').forEach(s => s.classList.add('hidden'));
  document.querySelectorAll('.nav-link').forEach(l => l.classList.remove('active'));

  const el = document.getElementById(id);
  if (el) el.classList.remove('hidden');

  const links = document.querySelectorAll('.nav-link');
  links.forEach(l => {
    if (l.getAttribute('onclick')?.includes(id)) l.classList.add('active');
  });

  State.currentSection = id;

  if (id === 'dashboard') refreshDashboard();
  if (id === 'admin') refreshAdminPanel();
  if (id === 'community') renderCommunityReports();

  window.scrollTo({ top: 0, behavior: 'smooth' });
}

/* ══════════════════════════════
   MODE SWITCHING
   ══════════════════════════════ */
function switchMode(mode) {
  State.currentMode = mode;

  document.getElementById('btn-url').classList.toggle('active', mode === 'url');
  document.getElementById('btn-scam').classList.toggle('active', mode === 'scam');

  document.getElementById('input-panel-url').classList.toggle('hidden', mode !== 'url');
  document.getElementById('input-panel-scam').classList.toggle('hidden', mode !== 'scam');

  // Hide results when switching
  document.getElementById('result-panel').classList.add('hidden');
  document.getElementById('analyzing-overlay').classList.add('hidden');
}

/* ══════════════════════════════
   CHAR COUNTERS
   ══════════════════════════════ */
function initCharCounters() {
  const urlInput = document.getElementById('url-input');
  const scamInput = document.getElementById('scam-input');

  urlInput.addEventListener('input', () => {
    document.getElementById('url-char').textContent = urlInput.value.length + ' characters';
  });
  scamInput.addEventListener('input', () => {
    document.getElementById('scam-char').textContent = scamInput.value.length + ' characters';
  });
}

function clearInput(type) {
  document.getElementById(type + '-input').value = '';
  document.getElementById(type + '-char').textContent = '0 characters';
  document.getElementById('result-panel').classList.add('hidden');
}

/* ══════════════════════════════
   PARTICLES
   ══════════════════════════════ */
function createParticles() {
  const container = document.getElementById('particles');
  for (let i = 0; i < 30; i++) {
    const p = document.createElement('div');
    p.className = 'particle';
    p.style.left = Math.random() * 100 + '%';
    p.style.top = Math.random() * 100 + '%';
    p.style.animationDuration = (Math.random() * 12 + 8) + 's';
    p.style.animationDelay = (Math.random() * 8) + 's';
    p.style.width = p.style.height = (Math.random() * 2 + 1.5) + 'px';
    p.style.opacity = Math.random() * 0.7 + 0.3;
    container.appendChild(p);
  }
}

/* ══════════════════════════════
   AI / ML / NLP ENGINE (Simulation)
   ══════════════════════════════ */

/* ── URL Analysis Engine ── */
function analyzeURL(url) {
  const reasons = [];
  const safeIndicators = [];
  const factors = {};

  // Feature extraction
  const lower = url.toLowerCase();
  let score = 0;

  // ─ Domain Checks ─
  const suspiciousTLDs = ['.xyz', '.tk', '.ml', '.ga', '.cf', '.click', '.loan', '.top', '.win', '.vip'];
  const legitimateDomains = ['google.com', 'microsoft.com', 'apple.com', 'amazon.com', 'paypal.com',
    'facebook.com', 'twitter.com', 'github.com', 'linkedin.com', 'youtube.com',
    'instagram.com', 'netflix.com', 'reddit.com', 'wikipedia.org', 'stackoverflow.com'];

  const isKnownLegit = legitimateDomains.some(d => lower.includes(d) && !lower.includes(d + '.'));

  if (isKnownLegit) {
    safeIndicators.push('Domain matches a well-known, trusted service');
    score -= 20;
    factors['Domain Trust'] = 10;
  }

  // ─ Homograph / typosquat ─
  const typosquatPatterns = [
    { pat: /paypa1|paypai|payp4l/i, msg: 'Typosquatting of "PayPal" detected' },
    { pat: /g00gle|g0ogle|goog1e/i, msg: 'Typosquatting of "Google" detected' },
    { pat: /micros0ft|rnicrosoft/i, msg: 'Typosquatting of "Microsoft" detected' },
    { pat: /arnazon|amaz0n|amazn/i, msg: 'Typosquatting of "Amazon" detected' },
    { pat: /app1e|appl3/i,          msg: 'Typosquatting of "Apple" detected' },
    { pat: /faceb00k|facbook/i,     msg: 'Typosquatting of "Facebook" detected' },
  ];
  typosquatPatterns.forEach(({ pat, msg }) => {
    if (pat.test(url)) {
      reasons.push({ icon: '⚠️', text: msg });
      score += 30;
    }
  });

  // ─ IP-based URL ─
  if (/https?:\/\/\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/.test(url)) {
    reasons.push({ icon: '🚨', text: 'URL uses a raw IP address instead of a domain name — common in phishing attacks' });
    score += 35;
    factors['IP Address'] = 90;
  } else {
    factors['IP Address'] = 5;
  }

  // ─ HTTPS ─
  if (url.startsWith('https://')) {
    safeIndicators.push('Uses HTTPS — encrypted connection');
    score -= 5;
    factors['SSL/HTTPS'] = 15;
  } else if (url.startsWith('http://')) {
    reasons.push({ icon: '⚠️', text: 'Connection is not encrypted (HTTP, not HTTPS) — credentials may be intercepted' });
    score += 15;
    factors['SSL/HTTPS'] = 75;
  }

  // ─ Long URL / obfuscation ─
  if (url.length > 100) {
    reasons.push({ icon: '🔎', text: 'Unusually long URL (' + url.length + ' chars) — often used to hide the real destination' });
    score += 12;
  }
  factors['URL Length'] = Math.min(url.length / 2, 80);

  // ─ Suspicious TLD ─
  const hasBadTLD = suspiciousTLDs.some(t => lower.includes(t));
  if (hasBadTLD) {
    reasons.push({ icon: '🌐', text: 'Suspicious top-level domain detected — commonly associated with free/spam domains' });
    score += 25;
    factors['TLD Risk'] = 80;
  } else {
    factors['TLD Risk'] = 15;
  }

  // ─ Excessive subdomains ─
  const domainPart = url.replace(/https?:\/\//, '').split('/')[0];
  const subdomainCount = (domainPart.match(/\./g) || []).length;
  if (subdomainCount >= 3) {
    reasons.push({ icon: '🕸️', text: subdomainCount + ' subdomain levels detected — used to disguise malicious domains' });
    score += 18 * (subdomainCount - 2);
  }
  factors['Subdomain Depth'] = Math.min(subdomainCount * 20, 90);

  // ─ Phishing keywords in URL ─
  const phishingKeywords = ['login', 'signin', 'account', 'verify', 'secure', 'update', 'confirm',
    'banking', 'password', 'credential', 'wallet', 'paypal', 'suspended', 'unlock'];
  const foundKeywords = phishingKeywords.filter(k => lower.includes(k));
  if (foundKeywords.length > 0) {
    reasons.push({ icon: '🎣', text: 'Phishing keywords in URL: "' + foundKeywords.join('", "') + '"' });
    score += foundKeywords.length * 8;
    factors['Keyword Risk'] = Math.min(foundKeywords.length * 20, 90);
  } else {
    factors['Keyword Risk'] = 5;
  }

  // ─ URL shorteners ─
  const shorteners = ['bit.ly', 'tinyurl', 't.co', 'goo.gl', 'ow.ly', 'short.link', 'rb.gy', 'cutt.ly', 'is.gd'];
  if (shorteners.some(s => lower.includes(s))) {
    reasons.push({ icon: '🔗', text: 'URL shortener detected — hides the true destination' });
    score += 20;
    factors['Obfuscation'] = 75;
  } else {
    factors['Obfuscation'] = 10;
  }

  // ─ Redirect parameters ─
  if (/[?&](redirect|url|next|goto|return|redir)=/i.test(url)) {
    reasons.push({ icon: '↪️', text: 'Open redirect parameter found — may bounce victim to a malicious site after login' });
    score += 15;
  }

  // ─ Special characters ─
  if (url.includes('@')) {
    reasons.push({ icon: '🚩', text: '"@" symbol in URL — forces browser to treat everything before it as credentials' });
    score += 30;
  }
  if ((url.match(/-/g) || []).length > 4) {
    reasons.push({ icon: '➖', text: 'Excessive hyphens in URL — classic brand-spoofing technique' });
    score += 10;
  }

  // ─ Domain age simulation ─
  const youngDomainPatterns = [/\d{4,}/, /random[a-z]+/];
  if (youngDomainPatterns.some(p => p.test(domainPart))) {
    reasons.push({ icon: '📅', text: 'Domain name pattern suggests a newly registered or auto-generated domain' });
    score += 15;
    factors['Domain Age'] = 80;
  } else {
    factors['Domain Age'] = 20;
  }

  // ─ Safe indicators ─
  if (reasons.length === 0 && !isKnownLegit) {
    safeIndicators.push('No suspicious URL patterns detected');
  }
  if (subdomainCount < 2) safeIndicators.push('Normal subdomain depth');
  if (!hasBadTLD && !isKnownLegit) safeIndicators.push('Reputable top-level domain');
  if (foundKeywords.length === 0) safeIndicators.push('No phishing-related keywords in URL');

  // Clamp score
  score = Math.max(2, Math.min(99, score));

  // Ensure factors are set
  if (!factors['Domain Trust']) factors['Domain Trust'] = isKnownLegit ? 10 : 40;

  return { score, reasons, safeIndicators, factors };
}

/* ── Scam Message NLP Engine ── */
function analyzeScamMessage(text) {
  const reasons = [];
  const safeIndicators = [];
  const factors = {};
  const lower = text.toLowerCase();

  let score = 0;

  // ─ Urgency cues ─
  const urgencyPhrases = ['act now', 'immediately', 'urgent', 'limited time', 'expires today',
    'last chance', 'don\'t delay', 'respond now', 'final notice', 'deadline', 'hurry',
    'within 24 hours', 'within 48 hours', 'account will be closed'];
  const foundUrgency = urgencyPhrases.filter(p => lower.includes(p));
  if (foundUrgency.length > 0) {
    reasons.push({ icon: '⏰', text: 'High urgency language detected: "' + foundUrgency.slice(0, 3).join('", "') + '"' });
    score += foundUrgency.length * 7;
    factors['Urgency'] = Math.min(foundUrgency.length * 22, 95);
  } else {
    factors['Urgency'] = 8;
  }

  // ─ Financial lures ─
  const financialPhrases = ['won', 'winner', 'prize', 'lottery', 'jackpot', 'reward', 'cash',
    'free money', 'transfer funds', 'million dollars', 'inheritance', 'unclaimed',
    'bank transfer', 'wire transfer', 'bitcoin', 'crypto', 'investment opportunity',
    'double your money', 'guaranteed income'];
  const foundFinancial = financialPhrases.filter(p => lower.includes(p));
  if (foundFinancial.length > 0) {
    reasons.push({ icon: '💰', text: 'Financial lure language: "' + foundFinancial.slice(0, 3).join('", "') + '"' });
    score += foundFinancial.length * 8;
    factors['Financial Lure'] = Math.min(foundFinancial.length * 25, 95);
  } else {
    factors['Financial Lure'] = 5;
  }

  // ─ Impersonation ─
  const impersonation = ['dear customer', 'dear user', 'dear account holder', 'valued customer',
    'irs', 'federal bureau', 'social security', 'government', 'bank of america', 'chase bank',
    'your bank', 'paypal team', 'amazon security', 'microsoft security', 'apple support',
    'technical support', 'tax authority', 'customs department'];
  const foundImpersonation = impersonation.filter(p => lower.includes(p));
  if (foundImpersonation.length > 0) {
    reasons.push({ icon: '🎭', text: 'Possible impersonation detected: "' + foundImpersonation.slice(0, 2).join('", "') + '"' });
    score += foundImpersonation.length * 10;
    factors['Impersonation'] = Math.min(foundImpersonation.length * 30, 95);
  } else {
    factors['Impersonation'] = 10;
  }

  // ─ Personal info harvesting ─
  const harvestPhrases = ['confirm your password', 'enter your password', 'verify your account',
    'social security number', 'credit card number', 'card details', 'cvv', 'pin number',
    'date of birth', 'mother\'s maiden name', 'security question', 'banking details',
    'provide your', 'send us your', 'update your billing'];
  const foundHarvest = harvestPhrases.filter(p => lower.includes(p));
  if (foundHarvest.length > 0) {
    reasons.push({ icon: '🕵️', text: 'Credential/personal data harvesting detected: "' + foundHarvest.slice(0, 2).join('", "') + '"' });
    score += foundHarvest.length * 15;
    factors['Data Harvesting'] = Math.min(foundHarvest.length * 40, 95);
  } else {
    factors['Data Harvesting'] = 5;
  }

  // ─ Suspicious links embedded ─
  const hasLinks = /https?:\/\/\S+/.test(text);
  const hasShortLinks = /bit\.ly|tinyurl|goo\.gl|t\.co|ow\.ly|rb\.gy/i.test(text);
  if (hasShortLinks) {
    reasons.push({ icon: '🔗', text: 'Shortened or obfuscated links embedded in message — hides real destination' });
    score += 20;
    factors['Embedded Links'] = 80;
  } else if (hasLinks) {
    reasons.push({ icon: '🔗', text: 'External links detected — verify before clicking' });
    score += 10;
    factors['Embedded Links'] = 45;
  } else {
    factors['Embedded Links'] = 8;
  }

  // ─ Threats / fear tactics ─
  const threatPhrases = ['account suspended', 'account will be closed', 'legal action', 'arrest',
    'your account has been compromised', 'unauthorized access', 'you have been selected',
    'failure to respond', 'penalty', 'fine', 'lawsuit'];
  const foundThreats = threatPhrases.filter(p => lower.includes(p));
  if (foundThreats.length > 0) {
    reasons.push({ icon: '😰', text: 'Fear/threat tactics: "' + foundThreats.slice(0, 2).join('", "') + '"' });
    score += foundThreats.length * 10;
    factors['Fear Tactics'] = Math.min(foundThreats.length * 30, 92);
  } else {
    factors['Fear Tactics'] = 5;
  }

  // ─ Grammar / spelling signals ─
  const grammarFlags = ['kindly', 'revert back', 'do the needful', 'please to', 'been selected as'];
  const foundGrammar = grammarFlags.filter(g => lower.includes(g));
  if (foundGrammar.length > 0) {
    reasons.push({ icon: '✏️', text: 'Grammar patterns associated with scam templates: "' + foundGrammar.join('", "') + '"' });
    score += foundGrammar.length * 6;
    factors['Grammar Signals'] = Math.min(foundGrammar.length * 25, 70);
  } else {
    factors['Grammar Signals'] = 10;
  }

  // ─ Safe signals ─
  const safeTerms = ['regards', 'sincerely', 'best wishes', 'thank you for your purchase',
    'order confirmation', 'invoice', 'receipt'];
  const foundSafe = safeTerms.filter(s => lower.includes(s));
  if (foundSafe.length > 0 && score < 40) {
    safeIndicators.push('Formal, professional sign-off language found');
  }

  if (score < 20) {
    safeIndicators.push('No urgency language detected');
    safeIndicators.push('No financial lure patterns found');
    safeIndicators.push('No suspicious link patterns embedded');
    safeIndicators.push('Message tone appears neutral and informational');
  } else if (score < 45) {
    safeIndicators.push('Some legitimate patterns present');
    if (!hasShortLinks) safeIndicators.push('No suspicious URL shorteners detected');
  }

  // Ensure all factors set
  if (!factors['Urgency'])        factors['Urgency']        = 8;
  if (!factors['Financial Lure']) factors['Financial Lure'] = 5;
  if (!factors['Impersonation'])  factors['Impersonation']  = 10;
  if (!factors['Data Harvesting'])factors['Data Harvesting']= 5;
  if (!factors['Embedded Links']) factors['Embedded Links'] = 8;
  if (!factors['Fear Tactics'])   factors['Fear Tactics']   = 5;

  score = Math.max(2, Math.min(99, score));

  return { score, reasons, safeIndicators, factors };
}

/* ══════════════════════════════
   ANALYZE FLOW
   ══════════════════════════════ */
function analyzeContent(type) {
  const input = document.getElementById(type + '-input').value.trim();
  if (!input) {
    showToast('⚠️  Please paste content before analyzing.', 3000);
    return;
  }

  // Hide results, show overlay
  document.getElementById('result-panel').classList.add('hidden');
  document.getElementById('analyzing-overlay').classList.remove('hidden');

  // Reset steps
  ['step1','step2','step3','step4'].forEach((id, i) => {
    const el = document.getElementById(id);
    el.className = 'step' + (i === 0 ? ' active' : '');
  });

  // Simulate multi-step analysis with delays
  const steps = ['step1','step2','step3','step4'];
  let i = 0;
  const stepInterval = setInterval(() => {
    if (i > 0) {
      document.getElementById(steps[i - 1]).className = 'step done';
    }
    if (i < steps.length) {
      document.getElementById(steps[i]).className = 'step active';
      i++;
    } else {
      clearInterval(stepInterval);
      // Run analysis
      const result = type === 'url' ? analyzeURL(input) : analyzeScamMessage(input);
      State.lastResult = { type, input, ...result };

      setTimeout(() => {
        document.getElementById('analyzing-overlay').classList.add('hidden');
        renderResult(result, type, input);
        logAnalysis(type, input, result);
      }, 400);
    }
  }, 550);
}

/* ══════════════════════════════
   RENDER RESULT
   ══════════════════════════════ */
function renderResult(result, type, input) {
  const { score, reasons, safeIndicators, factors } = result;
  const panel = document.getElementById('result-panel');

  // ─ Classification ─
  let level, levelClass, emoji;
  if (score >= 60) {
    level = 'High Risk / Phishing';
    levelClass = 'danger';
    emoji = '🚨';
  } else if (score >= 30) {
    level = 'Suspicious';
    levelClass = 'warn';
    emoji = '⚠️';
  } else {
    level = 'Likely Legitimate';
    levelClass = 'safe';
    emoji = '✅';
  }

  // Banner class
  const banner = document.getElementById('result-banner');
  banner.className = 'result-banner banner-' + levelClass;

  // Verdict
  document.getElementById('result-verdict').innerHTML = `
    <span>${emoji}</span>
    <span class="verdict-${levelClass}">${level}</span>
    <span style="font-size:1rem;color:var(--muted-text);font-weight:400;margin-left:.5rem">
      — ${type === 'url' ? 'URL Analysis' : 'Message Analysis'}
    </span>`;

  // Risk level badge
  const badge = document.getElementById('risk-level-badge');
  badge.textContent = level;
  badge.className = 'risk-level-badge badge-' + levelClass;

  // ─ Gauge Chart ─
  document.getElementById('gauge-score-val').textContent = score;
  destroyChart('gaugeChart');
  const gaugeColor = score >= 60 ? '#ef4444' : score >= 30 ? '#f59e0b' : '#22c55e';
  State.charts['gaugeChart'] = new Chart(document.getElementById('gaugeChart'), {
    type: 'doughnut',
    data: {
      datasets: [{
        data: [score, 100 - score],
        backgroundColor: [gaugeColor, 'rgba(0,0,0,0.06)'],
        borderWidth: 0,
        circumference: 270,
        rotation: 225,
      }]
    },
    options: {
      responsive: false,
      cutout: '75%',
      animation: { duration: 800, easing: 'easeOutQuart' },
      plugins: { legend: { display: false }, tooltip: { enabled: false } }
    }
  });

  // ─ Breakdown Bar Chart ─
  destroyChart('breakdownChart');
  const factorLabels = Object.keys(factors);
  const factorValues = Object.values(factors);
  const barColors = factorValues.map(v => v >= 65 ? '#ef4444' : v >= 35 ? '#f59e0b' : '#22c55e');
  State.charts['breakdownChart'] = new Chart(document.getElementById('breakdownChart'), {
    type: 'bar',
    data: {
      labels: factorLabels,
      datasets: [{
        label: 'Risk Factor Score',
        data: factorValues,
        backgroundColor: barColors,
        borderRadius: 6,
        borderSkipped: false,
      }]
    },
    options: {
      responsive: true,
      indexAxis: 'y',
      animation: { duration: 700 },
      scales: {
        x: {
          min: 0, max: 100,
          grid: { color: 'rgba(0,0,0,0.06)' },
          ticks: { color: '#64748b', font: { size: 11 } },
        },
        y: {
          grid: { display: false },
          ticks: { color: '#334155', font: { size: 11 } }
        }
      },
      plugins: {
        legend: { display: false },
        tooltip: {
          callbacks: {
            label: ctx => ' Risk Level: ' + ctx.parsed.x + '/100'
          }
        }
      }
    }
  });

  // ─ Radar Chart ─
  destroyChart('radarChart');
  const radarLabels = type === 'url'
    ? ['Domain Trust', 'SSL/HTTPS', 'TLD Risk', 'Keyword Risk', 'Obfuscation', 'URL Length']
    : ['Urgency', 'Financial Lure', 'Impersonation', 'Data Harvesting', 'Embedded Links', 'Fear Tactics'];
  const radarData = radarLabels.map(l => factors[l] ?? Math.floor(Math.random() * 20 + 5));
  State.charts['radarChart'] = new Chart(document.getElementById('radarChart'), {
    type: 'radar',
    data: {
      labels: radarLabels,
      datasets: [{
        label: 'Threat Profile',
        data: radarData,
        fill: true,
        backgroundColor: score >= 60 ? 'rgba(239,68,68,0.15)' : score >= 30 ? 'rgba(245,158,11,0.15)' : 'rgba(34,197,94,0.15)',
        borderColor: gaugeColor,
        pointBackgroundColor: gaugeColor,
        pointRadius: 4,
        borderWidth: 2,
      }]
    },
    options: {
      responsive: false,
      animation: { duration: 700 },
      scales: {
        r: {
          min: 0, max: 100,
          grid: { color: 'rgba(0,0,0,0.08)' },
          angleLines: { color: 'rgba(0,0,0,0.08)' },
          ticks: { display: false },
          pointLabels: { color: '#334155', font: { size: 11 } }
        }
      },
      plugins: { legend: { display: false } }
    }
  });

  // ─ Why Suspicious ─
  const whyCard = document.getElementById('why-card');
  const whyList = document.getElementById('why-list');
  whyList.innerHTML = '';
  if (reasons.length > 0) {
    reasons.forEach(r => {
      const li = document.createElement('li');
      li.innerHTML = `<span class="li-icon">${r.icon}</span><span>${r.text}</span>`;
      whyList.appendChild(li);
    });
    whyCard.classList.remove('hidden');
  } else {
    whyCard.classList.add('hidden');
  }

  // ─ Safe Indicators ─
  const safeCard = document.getElementById('safe-card');
  const safeList = document.getElementById('safe-list');
  safeList.innerHTML = '';
  if (safeIndicators.length > 0) {
    safeIndicators.forEach(s => {
      const li = document.createElement('li');
      li.innerHTML = `<span class="li-icon">✅</span><span>${s}</span>`;
      safeList.appendChild(li);
    });
    safeCard.classList.remove('hidden');
  } else {
    safeCard.classList.add('hidden');
  }

  panel.classList.remove('hidden');
  panel.scrollIntoView({ behavior: 'smooth', block: 'start' });
}

function destroyChart(id) {
  if (State.charts[id]) {
    State.charts[id].destroy();
    delete State.charts[id];
  }
}

function resetAnalysis() {
  document.getElementById('result-panel').classList.add('hidden');
  document.getElementById('url-input').value = '';
  document.getElementById('scam-input').value = '';
  document.getElementById('url-char').textContent = '0 characters';
  document.getElementById('scam-char').textContent = '0 characters';
  window.scrollTo({ top: 0, behavior: 'smooth' });
}

/* ══════════════════════════════
   LOGGING / HISTORY
   ══════════════════════════════ */
function logAnalysis(type, input, result) {
  const { score } = result;
  const level = score >= 60 ? 'High Risk' : score >= 30 ? 'Suspicious' : 'Legitimate';
  const entry = {
    type: type === 'url' ? '🔗 URL' : '💬 Message',
    content: input.length > 50 ? input.substring(0, 50) + '…' : input,
    score,
    level,
    time: new Date().toLocaleTimeString()
  };
  State.analyses.unshift(entry);
  if (State.analyses.length > 50) State.analyses.pop();

  // update dashboard counts
  if (level === 'High Risk') State.adminReports.pending.unshift({ ...entry, id: Date.now() });
}

/* ══════════════════════════════
   DASHBOARD
   ══════════════════════════════ */
function initDashboardCharts() {
  // Pie chart
  const pieCtx = document.getElementById('dashPieChart');
  if (pieCtx) {
    State.charts['dashPie'] = new Chart(pieCtx, {
      type: 'doughnut',
      data: {
        labels: ['Legitimate', 'Suspicious', 'High Risk'],
        datasets: [{
          data: [1842, 278, 124],
          backgroundColor: ['rgba(34,197,94,0.7)', 'rgba(245,158,11,0.7)', 'rgba(239,68,68,0.7)'],
          borderColor: ['rgba(34,197,94,1)', 'rgba(245,158,11,1)', 'rgba(239,68,68,1)'],
          borderWidth: 2,
        }]
      },
      options: {
        responsive: true,
        cutout: '60%',
        plugins: {
          legend: {
            position: 'bottom',
            labels: { color: '#94a3b8', padding: 16, font: { size: 12 } }
          }
        }
      }
    });
  }

  // Line chart
  const lineCtx = document.getElementById('dashLineChart');
  if (lineCtx) {
    const labels = Array.from({ length: 30 }, (_, i) => {
      const d = new Date(); d.setDate(d.getDate() - (29 - i));
      return d.toLocaleDateString('en', { month: 'short', day: 'numeric' });
    });
    const genData = (base, variance) =>
      Array.from({ length: 30 }, () => Math.floor(base + (Math.random() - 0.5) * variance));

    State.charts['dashLine'] = new Chart(lineCtx, {
      type: 'line',
      data: {
        labels,
        datasets: [
          {
            label: 'Legitimate',
            data: genData(62, 30),
            borderColor: '#22c55e',
            backgroundColor: 'rgba(34,197,94,0.08)',
            fill: true, tension: 0.4, pointRadius: 0,
          },
          {
            label: 'Suspicious',
            data: genData(9, 12),
            borderColor: '#f59e0b',
            backgroundColor: 'rgba(245,158,11,0.08)',
            fill: true, tension: 0.4, pointRadius: 0,
          },
          {
            label: 'High Risk',
            data: genData(4, 8),
            borderColor: '#ef4444',
            backgroundColor: 'rgba(239,68,68,0.08)',
            fill: true, tension: 0.4, pointRadius: 0,
          },
        ]
      },
      options: {
        responsive: true,
        interaction: { mode: 'index', intersect: false },
        scales: {
          x: { grid: { color: 'rgba(0,0,0,0.05)' }, ticks: { color: '#64748b', maxTicksLimit: 8, font: { size: 11 } } },
          y: { grid: { color: 'rgba(0,0,0,0.05)' }, ticks: { color: '#64748b', font: { size: 11 } } }
        },
        plugins: {
          legend: { labels: { color: '#334155', font: { size: 12 } } }
        }
      }
    });
  }
}

function refreshDashboard() {
  const tbody = document.getElementById('recent-tbody');
  if (!tbody) return;

  if (State.analyses.length === 0) {
    tbody.innerHTML = '<tr><td colspan="5" class="empty-row">No analyses yet. Run a detection to see results here.</td></tr>';
    return;
  }

  const levelBadge = (l) => {
    const map = { 'High Risk': 'danger', 'Suspicious': 'warn', 'Legitimate': 'safe' };
    return `<span class="risk-level-badge badge-${map[l] || 'safe'}" style="display:inline-block;padding:.2rem .75rem;font-size:.72rem;border-radius:999px">${l}</span>`;
  };

  tbody.innerHTML = State.analyses.slice(0, 15).map(a => `
    <tr>
      <td>${a.type}</td>
      <td style="font-family:monospace;font-size:.82rem;max-width:260px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${a.content}</td>
      <td>
        <div style="display:flex;align-items:center;gap:.5rem">
          <div style="height:6px;width:${a.score}px;max-width:80px;background:${a.score>=60?'#dc2626':a.score>=30?'#d97706':'#16a34a'};border-radius:3px"></div>
          <span style="font-size:.82rem;color:var(--text);font-weight:600">${a.score}</span>
        </div>
      </td>
      <td>${levelBadge(a.level)}</td>
      <td style="color:var(--muted-text);font-size:.8rem">${a.time}</td>
    </tr>
  `).join('');

  // Update counts
  const high = State.analyses.filter(a => a.level === 'High Risk').length;
  const sus  = State.analyses.filter(a => a.level === 'Suspicious').length;
  const safe = State.analyses.filter(a => a.level === 'Legitimate').length;
  const base = { high: 124, sus: 278, safe: 1842 };
  document.getElementById('dash-high').textContent = (base.high + high).toLocaleString();
  document.getElementById('dash-sus').textContent  = (base.sus + sus).toLocaleString();
  document.getElementById('dash-safe').textContent = (base.safe + safe).toLocaleString();
  document.getElementById('dash-reports').textContent = (47 + State.communityReports.length).toLocaleString();
}

/* ══════════════════════════════
   COMMUNITY
   ══════════════════════════════ */
function submitReport() {
  const type    = document.getElementById('report-type').value;
  const content = document.getElementById('report-content').value.trim();
  const detail  = document.getElementById('report-detail').value.trim();

  if (!content) {
    showToast('⚠️  Please enter content to report.', 3000);
    return;
  }

  const report = {
    id: Date.now(),
    type,
    content: content.length > 100 ? content.substring(0, 100) + '…' : content,
    detail,
    time: new Date().toLocaleString(),
    status: 'pending'
  };

  State.communityReports.unshift(report);
  State.adminReports.pending.unshift({ ...report });

  document.getElementById('report-content').value = '';
  document.getElementById('report-detail').value  = '';

  showToast('✅  Report submitted! Thank you for helping protect the community.', 4000);
  renderCommunityReports();
}

function renderCommunityReports() {
  const wrap = document.getElementById('community-reports-wrap');
  if (!wrap) return;

  if (State.communityReports.length === 0) {
    wrap.innerHTML = '<p style="color:var(--muted)">No community reports yet. Be the first to report a threat!</p>';
    return;
  }

  const typeLabel = { url: '🔗 URL', sms: '📱 SMS', email: '📧 Email', other: '📋 Other' };
  wrap.innerHTML = State.communityReports.map(r => `
    <div class="community-report-item">
      <div>
        <span class="report-item-type">${typeLabel[r.type] || r.type}</span>
        <p class="report-item-content">${r.content}</p>
        ${r.detail ? `<p style="font-size:.78rem;color:var(--muted)">${r.detail}</p>` : ''}
      </div>
      <div style="text-align:right;flex-shrink:0">
        <div class="report-item-time">${r.time}</div>
        <div style="margin-top:.4rem">
          <span class="risk-level-badge badge-${r.status === 'verified' ? 'danger' : r.status === 'dismissed' ? 'safe' : 'warn'}"
            style="display:inline-block;padding:.2rem .65rem;font-size:.7rem;border-radius:999px">
            ${r.status.charAt(0).toUpperCase() + r.status.slice(1)}
          </span>
        </div>
      </div>
    </div>
  `).join('');
}

/* ══════════════════════════════
   ADMIN
   ══════════════════════════════ */
function adminLogin() {
  const pass = document.getElementById('admin-pass').value;
  if (pass === 'admin123') {
    State.adminLoggedIn = true;
    document.getElementById('admin-login').classList.add('hidden');
    document.getElementById('admin-panel').classList.remove('hidden');
    refreshAdminPanel();
    showToast('🔓 Admin access granted', 2500);
  } else {
    showToast('❌ Incorrect password', 3000);
  }
}

function adminTab(tab) {
  document.querySelectorAll('.admin-tab').forEach((t, i) => {
    const tabs = ['pending', 'verified', 'dismissed'];
    t.classList.toggle('active', tabs[i] === tab);
  });
  renderAdminContent(tab);
}

function refreshAdminPanel() {
  if (!State.adminLoggedIn) return;
  renderAdminContent('pending');
}

function renderAdminContent(tab) {
  const container = document.getElementById('admin-content');
  const items = State.adminReports[tab] || [];

  if (items.length === 0) {
    container.innerHTML = `<p style="color:var(--muted);padding:1rem 0">No ${tab} reports.</p>`;
    return;
  }

  container.innerHTML = items.map(item => `
    <div class="community-report-item" style="margin-bottom:.75rem">
      <div style="flex:1">
        <div style="display:flex;gap:.5rem;align-items:center;margin-bottom:.35rem">
          <span class="report-item-type">${item.type || 'unknown'}</span>
          <span style="font-size:.72rem;color:var(--muted)">#${item.id}</span>
        </div>
        <p class="report-item-content">${item.content}</p>
        <p style="font-size:.75rem;color:var(--muted)">${item.time || ''}</p>
      </div>
      ${tab === 'pending' ? `
        <div style="display:flex;flex-direction:column;gap:.5rem;flex-shrink:0">
          <button onclick="adminAction(${item.id},'verified')" style="padding:.4rem .85rem;background:rgba(239,68,68,0.15);border:1px solid rgba(239,68,68,0.35);color:#fca5a5;border-radius:6px;font-size:.8rem;cursor:pointer">
            ✅ Verify Threat
          </button>
          <button onclick="adminAction(${item.id},'dismissed')" style="padding:.4rem .85rem;background:rgba(34,197,94,0.1);border:1px solid rgba(34,197,94,0.25);color:#86efac;border-radius:6px;font-size:.8rem;cursor:pointer">
            🗑 Dismiss
          </button>
        </div>` : ''}
    </div>
  `).join('');
}

function adminAction(id, action) {
  const idx = State.adminReports.pending.findIndex(r => r.id === id);
  if (idx === -1) return;

  const item = State.adminReports.pending.splice(idx, 1)[0];
  item.status = action;
  State.adminReports[action].unshift(item);

  // Sync community reports
  const cr = State.communityReports.find(r => r.id === id);
  if (cr) cr.status = action;

  renderAdminContent('pending');
  showToast(action === 'verified' ? '🚨 Report verified as threat' : '✅ Report dismissed', 2500);
}

/* ══════════════════════════════
   REPORT FROM RESULT
   ══════════════════════════════ */
function reportThreat() {
  if (!State.lastResult) return;
  const { type, input } = State.lastResult;

  const report = {
    id: Date.now(),
    type: type === 'url' ? 'url' : 'other',
    content: input.length > 100 ? input.substring(0, 100) + '…' : input,
    detail: 'Reported from analysis result',
    time: new Date().toLocaleString(),
    status: 'pending'
  };

  State.communityReports.unshift(report);
  State.adminReports.pending.unshift({ ...report });

  showToast('🚨  Threat reported to community! Thank you.', 4000);
}

/* ══════════════════════════════
   TOAST
   ══════════════════════════════ */
function showToast(msg, duration = 3000) {
  const toast = document.getElementById('toast');
  toast.textContent = msg;
  toast.classList.remove('hidden');
  clearTimeout(State._toastTimer);
  State._toastTimer = setTimeout(() => toast.classList.add('hidden'), duration);
}
