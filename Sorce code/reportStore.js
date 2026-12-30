/* ═══════════════════════════════════════════════
   reportStore.js — Shared localStorage Report Database
   Persists across sessions. Pre-seeded with realistic data.
   ═══════════════════════════════════════════════ */

'use strict';

const STORE_KEY = 'cyberguard_reports';

/* ── Seed data shown to ALL users on first load ── */
const SEED_REPORTS = [
  {
    id: 's001', type: 'url', level: 'danger', score: 91,
    content: 'http://paypa1-secure.account-verify.xyz/login?redirect=wallet',
    detail: 'Typosquatting PayPal — stole credentials from 3 known victims',
    reportedBy: 'user_anon_4821', votes: 47, verified: true,
    timestamp: Date.now() - 1000 * 60 * 14
  },
  {
    id: 's002', type: 'sms', level: 'danger', score: 88,
    content: 'URGENT: Your SBI account has been suspended. Verify now at bit.ly/sbi-verify or face permanent closure within 24 hours.',
    detail: 'Impersonating State Bank of India — mass-sent scam SMS',
    reportedBy: 'user_anon_2294', votes: 83, verified: true,
    timestamp: Date.now() - 1000 * 60 * 38
  },
  {
    id: 's003', type: 'email', level: 'danger', score: 94,
    content: 'Dear Customer, Your Amazon Prime subscription failed. Update your credit card at http://amaz0n-billing.com/update to avoid cancellation.',
    detail: 'Phishing email — harvesting credit card details via fake Amazon page',
    reportedBy: 'user_anon_9173', votes: 122, verified: true,
    timestamp: Date.now() - 1000 * 60 * 65
  },
  {
    id: 's004', type: 'url', level: 'danger', score: 87,
    content: 'https://192.168.10.254/netbank/login?session=secure&verify=true',
    detail: 'Raw IP phishing page mimicking bank login portal',
    reportedBy: 'user_anon_7734', votes: 39, verified: true,
    timestamp: Date.now() - 1000 * 60 * 120
  },
  {
    id: 's005', type: 'sms', level: 'warn', score: 58,
    content: 'Congratulations! You have been selected as a lucky winner. Claim your prize of ₹50,000 at our website. Limited time offer!',
    detail: 'Lottery scam SMS — no legitimate company mentioned',
    reportedBy: 'user_anon_3312', votes: 28, verified: false,
    timestamp: Date.now() - 1000 * 60 * 180
  },
  {
    id: 's006', type: 'url', level: 'danger', score: 83,
    content: 'https://secure-microsoft-support.login-verify.xyz/windows-defender-alert',
    detail: 'Fake Microsoft tech support scam page — tries to install remote access tool',
    reportedBy: 'user_anon_5519', votes: 61, verified: true,
    timestamp: Date.now() - 1000 * 60 * 240
  },
  {
    id: 's007', type: 'email', level: 'danger', score: 90,
    content: 'IRS FINAL NOTICE: You owe $3,240 in unpaid taxes. Failure to pay within 48 hours will result in arrest. Call 1-888-555-0192 immediately.',
    detail: 'IRS impersonation scam — uses fear of arrest to extort money',
    reportedBy: 'user_anon_8847', votes: 97, verified: true,
    timestamp: Date.now() - 1000 * 60 * 320
  },
  {
    id: 's008', type: 'url', level: 'warn', score: 55,
    content: 'http://tinyurl.com/claim-prize-2026',
    detail: 'Shortened URL leading to suspicious prize claim page',
    reportedBy: 'user_anon_1102', votes: 19, verified: false,
    timestamp: Date.now() - 1000 * 60 * 420
  },
  {
    id: 's009', type: 'sms', level: 'danger', score: 86,
    content: 'Your HDFC debit card has been blocked. To unblock, share your card number, PIN and OTP with our agent at 1800-XXX-XXXX.',
    detail: 'Vishing scam — asking for OTP over phone/text to drain bank accounts',
    reportedBy: 'user_anon_6628', votes: 74, verified: true,
    timestamp: Date.now() - 1000 * 60 * 540
  },
  {
    id: 's010', type: 'email', level: 'warn', score: 47,
    content: 'Dear Friend, I am Mr. James Okafor from Lagos. I have $12.5 million USD unclaimed inheritance. I need your assistance to transfer funds…',
    detail: 'Classic advance fee fraud (419 scam)',
    reportedBy: 'user_anon_3395', votes: 34, verified: false,
    timestamp: Date.now() - 1000 * 60 * 700
  },
  {
    id: 's011', type: 'url', level: 'danger', score: 79,
    content: 'https://apple-id.account-locked-verify.tk/signin',
    detail: 'Apple ID phishing — fake iCloud login page on suspicious TLD',
    reportedBy: 'user_anon_7741', votes: 55, verified: true,
    timestamp: Date.now() - 1000 * 60 * 820
  },
  {
    id: 's012', type: 'sms', level: 'warn', score: 42,
    content: 'Hi, your parcel has been held at our depot. Pay ₹25 delivery fee to release: bit.ly/parcel-fee',
    detail: 'Parcel delivery scam — common smishing attack via SMS',
    reportedBy: 'user_anon_9920', votes: 22, verified: false,
    timestamp: Date.now() - 1000 * 60 * 960
  },
  {
    id: 's013', type: 'url', level: 'danger', score: 95,
    content: 'http://192.0.2.1@secure.paypal.com.evil-phish.ru/login',
    detail: 'Advanced URL obfuscation using @ trick — appears to be PayPal but redirects to Russian phishing server',
    reportedBy: 'user_anon_4410', votes: 88, verified: true,
    timestamp: Date.now() - 1000 * 60 * 1200
  },
  {
    id: 's014', type: 'email', level: 'danger', score: 82,
    content: 'Your Netflix subscription payment failed. Update your billing information within 24h to avoid account deactivation: http://netflix-billing-update.xyz',
    detail: 'Netflix phishing — mass email campaign targeting subscribers',
    reportedBy: 'user_anon_2287', votes: 66, verified: true,
    timestamp: Date.now() - 1000 * 60 * 1440
  },
  {
    id: 's015', type: 'sms', level: 'danger', score: 89,
    content: 'ALERT: Unauthorized login detected on your Google account from Russia. Verify immediately: goo.gl/secure-login or account will be deleted.',
    detail: 'Google account phishing via SMS — exploits security fear',
    reportedBy: 'user_anon_5531', votes: 103, verified: true,
    timestamp: Date.now() - 1000 * 60 * 1600
  },
  {
    id: 's016', type: 'call', level: 'danger', score: 93,
    content: 'Recorded Call: "This is the Cyber Crime Cell calling regarding an illegal parcel in your name. Do not hang up or tell anyone. Stay on video call and transfer your funds to a safe account for verification."',
    detail: 'Digital arrest scam call impersonating police / cyber cell to extort money',
    reportedBy: 'user_anon_6042', votes: 78, verified: true,
    timestamp: Date.now() - 1000 * 60 * 48
  },
  {
    id: 's017', type: 'call', level: 'danger', score: 87,
    content: 'Recorded Call: "Hello, calling from bank fraud department. Your debit card has an unauthorized transaction. Please read me the 6-digit OTP and install AnyDesk to cancel it right now."',
    detail: 'Bank vishing call requesting OTP and AnyDesk remote access',
    reportedBy: 'user_anon_3891', votes: 54, verified: true,
    timestamp: Date.now() - 1000 * 60 * 210
  }
];

/* ── Initialize store (seed if first visit) ── */
function initStore() {
  if (!localStorage.getItem(STORE_KEY)) {
    localStorage.setItem(STORE_KEY, JSON.stringify(SEED_REPORTS));
  }
}

/* ── Get all reports ── */
function getAllReports() {
  initStore();
  try {
    return JSON.parse(localStorage.getItem(STORE_KEY)) || [];
  } catch { return SEED_REPORTS; }
}

/* ── Add a new report ── */
function addReport(report) {
  const reports = getAllReports();
  reports.unshift(report);
  localStorage.setItem(STORE_KEY, JSON.stringify(reports));
}

/* ── Upvote a report ── */
function upvoteReport(id) {
  const reports = getAllReports();
  const r = reports.find(r => r.id === id);
  if (r) { r.votes = (r.votes || 0) + 1; }
  localStorage.setItem(STORE_KEY, JSON.stringify(reports));
  return r ? r.votes : 0;
}

/* ── Format time ago ── */
function timeAgo(ts) {
  const diff = Math.floor((Date.now() - ts) / 1000);
  if (diff < 60)   return diff + 's ago';
  if (diff < 3600) return Math.floor(diff/60) + 'm ago';
  if (diff < 86400)return Math.floor(diff/3600) + 'h ago';
  return Math.floor(diff/86400) + 'd ago';
}

/* ── Generate a new report object ── */
function createReport({ type, content, detail, score, level }) {
  return {
    id: 'u' + Date.now(),
    type, content, detail, score: score || 0, level: level || 'warn',
    reportedBy: 'user_anon_' + Math.floor(Math.random() * 9999),
    votes: 0, verified: false,
    timestamp: Date.now()
  };
}
