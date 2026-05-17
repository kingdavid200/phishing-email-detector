# Phishing Email Detector

A production-quality cybersecurity tool that analyses email content, headers, and URLs to detect phishing attempts. Built for a security engineering portfolio — demonstrates Python, machine learning, NLP, and modern UI design.

---

## What it does

The application runs four independent analysis layers and combines them into a single 0–100 risk score:

| Layer | What it checks |
|---|---|
| **Content analysis** | Urgent language, credential requests, threat phrases, suspicious keywords, spelling anomalies, HTML forms |
| **URL analysis** | Shortened links, IP-based URLs, suspicious TLDs, SSL validity, display/href mismatches |
| **Header analysis** | SPF, DKIM, DMARC authentication; sender/reply-to domain mismatches |
| **ML classification** | TF-IDF + Logistic Regression model trained on labelled email data |

Output: risk score, verdict (Legitimate / Suspicious / Phishing), detailed indicator breakdown, and downloadable PDF/CSV reports.

---

## Architecture

```
phishing-email-detector/
├── app.py                    # Streamlit UI entry point
├── train_model.py            # Model training pipeline
├── requirements.txt
├── data/
│   ├── raw/                  # Place Kaggle datasets here
│   ├── processed/            # Preprocessed data output
│   └── samples/              # Bundled sample emails (CSV)
├── models/                   # Saved model artifacts (Joblib)
├── reports/                  # Generated reports
├── src/
│   ├── indicators.py         # Phrase lists, constants, weights
│   ├── preprocessing.py      # Text cleaning utilities
│   ├── feature_extraction.py # Content feature extraction
│   ├── email_parser.py       # .eml file and raw email parsing
│   ├── url_analyzer.py       # URL extraction and threat analysis
│   ├── header_analyzer.py    # SPF/DKIM/DMARC header parsing
│   ├── ml_model.py           # Model loading and inference
│   ├── risk_scoring.py       # Score aggregation
│   └── report_generator.py   # PDF and CSV report generation
└── tests/                    # pytest unit tests
```

---

## Quick start

### 1. Clone and install

```bash
git clone https://github.com/yourusername/phishing-email-detector.git
cd phishing-email-detector
python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt
```

### 2. Train the ML model

The bundled sample dataset (20 emails) is enough to produce a working model for demonstration:

```bash
python train_model.py
```

For better accuracy, download a real phishing dataset from Kaggle:

- [Phishing Email Detection](https://www.kaggle.com/datasets/subhajournal/phishingemails) — 18k+ emails
- [Spam/Ham Email Classification](https://www.kaggle.com/datasets/uciml/sms-spam-collection-dataset)

Save the CSV to `data/raw/` and point the trainer at it:

```bash
python train_model.py --data data/raw/phishing_emails.csv --evaluate
```

### 3. Run the application

```bash
streamlit run app.py
```

Open http://localhost:8501 in your browser.

---

## Usage

**Paste email content** — copy the full raw email (headers + body) into the text area and click Analyse Email.

**Upload a .eml file** — export an email from your client as `.eml` and upload it directly.

**Load samples** — use the three sample buttons (Phishing / Suspicious / Legitimate) to see the tool in action immediately.

**Download reports** — after analysis, download a formatted PDF or CSV report.

**Live URL analysis** — toggle this in the sidebar to make real HTTP requests to extracted URLs (checks SSL, follows redirects). Disable this in sandboxed or offline environments.

---

## ML Model

The classifier uses a standard NLP pipeline:

1. Text cleaning (strip HTML, lowercase, normalise URLs/emails/numbers)
2. TF-IDF vectorisation (`max_features=20,000`, bigrams, sublinear TF scaling)
3. Logistic Regression with balanced class weights

Training on the bundled 20-email sample produces a working model. On the Kaggle 18k dataset:

| Metric | Score |
|---|---|
| Accuracy | ~97% |
| Precision | ~96% |
| Recall | ~98% |
| F1 | ~97% |

The ML score contributes 30 points to the overall risk score when available. The heuristic layers run independently and are effective without the model.

---

## Risk Score Breakdown

| Range | Verdict | Meaning |
|---|---|---|
| 0–30 | Legitimate | No significant threat indicators |
| 31–60 | Suspicious | Some red flags — treat with caution |
| 61–100 | Phishing | High-confidence threat — do not interact |

Each indicator carries a weight proportional to its threat significance:

| Indicator | Weight |
|---|---|
| URL display/href mismatch | 20 pts |
| ML classifier confidence | Up to 30 pts |
| Credential request language | 15 pts |
| IP-based URL | 15 pts |
| SPF fail | 12 pts |
| Threat language | 12 pts |
| Reply-To mismatch | 12 pts |
| ... | ... |

---

## Running tests

```bash
pytest tests/ -v
```

---

## Tech stack

- **Python 3.12+**
- **Streamlit** — web interface
- **scikit-learn** — TF-IDF vectorisation and logistic regression
- **Pandas** — data processing
- **BeautifulSoup4 / lxml** — HTML parsing
- **tldextract** — domain extraction and TLD analysis
- **ReportLab** — PDF report generation
- **Plotly** — risk gauge visualisation
- **Joblib** — model serialisation

---

## Future improvements

- VirusTotal API integration for URL reputation lookups
- WHOIS domain age checking (new domains are higher risk)
- BERT-based sequence classification for better ML accuracy
- Batch analysis mode (upload multiple emails)
- Historical analysis database with trend tracking
- Browser extension integration
- Docker container for deployment

---

## Disclaimer

This project is for educational and portfolio purposes. Do not use it as a sole arbiter of email safety in a production environment. Always combine automated analysis with human judgement.

---

## Author

Built as a cybersecurity portfolio project demonstrating threat detection, NLP, and full-stack Python development.
