# XSS Shield — XSS Detection & Prevention System

A Flask-based web application that detects and blocks Cross-Site Scripting (XSS) attacks in real time using a hybrid **pattern-matching + Machine Learning** detection engine, with a live admin dashboard for monitoring attack attempts.

**🔗 Live Demo:** https://xss-detection-by-mavia.onrender.com/
**👤 Developer Portfolio:** https://maviashariff.github.io/MavsPortfolio/#home

---

## Overview

XSS Shield accepts user-submitted comments and inspects each one through two layers of detection before it ever reaches storage:

1. **Regex-based validator** — checks for known XSS patterns (script tags, `javascript:` URIs, event handlers like `onerror`/`onload`) after URL-decoding the input to catch encoded payloads.
2. **ML classifier** — a Naive Bayes model (scikit-learn) trained to flag malicious patterns the regex layer might miss.

Flagged input is sanitized and logged before being stored — nothing malicious is saved as-is, and every blocked attempt is recorded for review in the admin dashboard.

## Features

- Real-time XSS detection (regex + ML hybrid)
- Automatic input sanitization before database storage
- Attack logging with timestamped records
- Admin dashboard — view attack stats, breakdown by attack type, recent attempts
- Session-based admin authentication
- Comment moderation (delete individual comments, clear all)
- SQLite persistence for comments

## Tech Stack

| Layer | Technology |
|---|---|
| Backend | Python, Flask |
| ML | scikit-learn (Naive Bayes, CountVectorizer) |
| Database | SQLite |
| Server | Gunicorn |
| Frontend | HTML, CSS, Jinja2 |
| Hosting | Render |

## Project Structure

```
XSS-detector/
├── app.py                  # Main Flask app & routes
├── detector/
│   ├── validator.py        # Regex-based XSS pattern detection
│   ├── sanitizer.py        # Input sanitization
│   └── ml_model.py         # Naive Bayes ML classifier
├── templates/
│   ├── index.html
│   ├── comments.html
│   ├── login.html
│   ├── admin.html
│   ├── blocked.html
│   └── result.html
├── requirements.txt
└── runtime.txt
```

## Run Locally

**Prerequisites:** Python 3.11+, pip, git

```bash
# Clone the repository
git clone https://github.com/maviashariff/XSS-detector-mav.git
cd XSS-detector-mav

# Create and activate a virtual environment
python -m venv venv
venv\Scripts\activate        # Windows
source venv/bin/activate     # macOS/Linux

# Install dependencies
pip install -r requirements.txt

# Run the app
python app.py
```

The app will start at `http://127.0.0.1:5000`.

## Disclaimer

This project is built for educational purposes to demonstrate XSS attack vectors and mitigation techniques. Do not use the ML training dataset or detection logic as a production-grade security solution without further hardening.

---

Built by **[Mavia Shariff](https://maviashariff.github.io/MavsPortfolio/#home)**
