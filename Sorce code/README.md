# CyberGuard AI – Phishing & Scam Detection Platform

A browser-based tool that checks URLs, messages and call transcripts for common signs of phishing and scams, and gives a risk score from 0 to 100.

Live site: https://cyberguard-ai-iota.vercel.app/

## Features
- **URL Detection** – typosquatting, raw IP address, HTTPS, suspicious domain endings, keywords, shorteners
- **Scam Message Detection** – urgency, money lures, impersonation, data harvesting, links, threats
- **Call Recording Detection** – transcript checks, caller number checks, in-browser audio measurements, live dictation
- **Community Threat Feed** – report, search, filter, sort and upvote
- **Dashboard and Admin panel** – demonstration versions (see Limitations)

## How it works
Detection is **rule-based**: fixed keyword lists and pattern checks add points to a score. There is no trained machine learning model.
60 and above is High Risk, 30–59 Suspicious, below 30 Likely Legitimate.

## Tech stack
HTML5, CSS3, JavaScript (no framework), Chart.js, Google Fonts, Web Audio API, Web Speech API, browser localStorage. Hosted on Vercel.

## Project structure
| File | Purpose |
|---|---|
| `index.html`, `app.js` | Home page, dashboard and admin panel |
| `url-detection.html` | URL checker |
| `scam-detection.html` | Message checker |
| `call-detection.html` | Call checker |
| `community.html`, `community.css` | Community feed |
| `engine.js` | Scoring rules used by the three checkers |
| `reportStore.js` | Report storage (localStorage) and sample reports |
| `style.css`, `detect-page.css` | Styles |

## Run locally
No build step or installation is needed. An internet connection is needed for Chart.js and fonts.

```
python -m http.server 8000
```
Then open http://localhost:8000

## Limitations and known issues
- Community reports are stored in each visitor's own browser and are not shared between users. The feed starts with sample reports.
- Dashboard totals are fixed sample numbers. Its charts currently do not load.
- The admin panel is a demonstration: the password is in the code, and it is not connected to the community feed.
- Keyword matching can raise false alarms (for example, "first" matches "irs", and `microsoft.com` is flagged as a shortened link).
- The figures on the home page (accuracy, users, threats stopped) are placeholders, not measurements.

## Team
Gokul, Aruneshwary, Swathi G, Sri Ponmuhil LS

Guide: Dr.M.Rajasekaran, Computer Science and Engineering, Kalasalingam Academy of Research and Education
