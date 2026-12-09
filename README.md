# Real-Time Fake Website Detection Using URL and Domain Features

Hybrid phishing-URL detector: scikit-learn model (8 UCI features) + deterministic
security rules, fused as `0.7 × ML + 0.3 × rules` with override thresholds, served
through a Flask web app. The suspect page is never fetched.

## Setup
```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

## 1. Dataset
`data/phishing_uci.csv` is included — the UCI Phishing Websites dataset (11,055 rows,
Mohammad, McCluskey & Thabtah 2015; CC BY 4.0). The original ARFF also works:
https://archive.ics.uci.edu/dataset/327/phishing+websites

Encoding convention (verified against the data): **1 = legitimate indicator,
0 = suspicious, −1 = phishing indicator**; `Result` −1 = phishing, 1 = legitimate.

## 2. Train the model
A trained model (`models/fake_website_model.pkl`) and its `metrics.json` are included,
so this step is optional. To retrain:
```bash
python train_model.py --data data/phishing_uci.csv --model rf
```
### Model Performance

**Baseline Model – 8 URL Features**
- Accuracy: 72.6%
- Precision (phishing): 64.7%
- Recall (phishing): 83.9%
- 5-fold cross-validation accuracy: 73.9%

**Enhanced Model – SSL, WHOIS and DNS Features**
- Accuracy: 90.8–92.9%
- Improved phishing detection using additional domain and security signals.
- Evaluated on the same train-test split.

Writes `models/fake_website_model.pkl` and `models/metrics.json` (accuracy, precision,
recall, F1, confusion matrix, feature importance) — copy the numbers into the report.

## 3. Run the web app
```bash
python app.py
```
Open http://127.0.0.1:5000 . JSON API for the future browser extension:
```bash
curl -X POST http://127.0.0.1:5000/api/analyze -H "Content-Type: application/json" \
     -d '{"url": "http://192.168.4.21/secure-login"}'
```

## 4. Tests
```bash
pytest -q
```

## 5. Ablation / drift evaluation (Final Review)
Create `data/fresh_urls.csv` with columns `url,label` (1 = phishing from PhishTank,
0 = legitimate from Tranco/Alexa top sites), then:
```bash
python evaluate.py --urls data/fresh_urls.csv
```
## System Architecture

![Fake Website Detector Architecture](screenshots/architecture.png)

## 6. Pages
`/` check a URL · `/analyze` result · `/about` team and method · `POST /api/analyze` JSON
Prints accuracy / precision / recall / F1 for ML-only, rules-only and hybrid.

## 📸 Application Screenshots

### Homepage
![Homepage](screenshots/01_homepage.png)

### Detection Rules
![Detection Rules](screenshots/02_detection_rules.png)

### Model Explanation
![Model Explanation](screenshots/03_model_explanation.png)

### How It Works
![How It Works](screenshots/04_how_it_works.png)

### Phishing Patterns
![Phishing Patterns](screenshots/05_phishing_patterns.png)

### About the Project
![About Project](screenshots/06_about_project.png)

### Model Details
![Model Details](screenshots/07_model_details.png)

### Technology Stack
![Technology Stack](screenshots/08_technology_stack.png)

## 🎥 Project Demo Video

Watch the complete working demo of the Fake Website Detector:

[▶ Watch Fake Website Detector Demo](https://drive.google.com/file/d/1249gpF-6O5FOxRL0ZBjwWBQqhDliyZDF/view?usp=sharing)

The demo covers the application homepage, URL submission, and detection results.
## Layout
```
app.py              Flask routes  (/ , /analyze , /api/analyze)
train_model.py      offline training + metrics
evaluate.py         ML vs rules vs hybrid ablation
detector/
  config.py         all weights, thresholds, keyword watchlist, shortener list
  features.py       FeatureExtractor  – 8 features encoded -1/0/1
  classifier.py     PhishingClassifier – loads .pkl, P(phishing) → ML risk %
  rules.py          SecurityRuleEngine – 5 rules + keyword scan → rule score + warnings
  scorer.py         HybridScorer – weighted fusion, overrides, verdict
  segments.py       segment_url – annotated URL tokens for the result-page hero
templates/          index.html, result.html (Figma design, Jinja-wired)
static/style.css
tests/              pytest unit tests
```

## Tuning
Everything adjustable lives in `detector/config.py`: `ML_WEIGHT`, `RULE_WEIGHT`,
`OVERRIDES`, `PHISHING_THRESHOLD`, `RULE_WEIGHTS`, `SUSPICIOUS_KEYWORDS`, `SHORTENERS`.
