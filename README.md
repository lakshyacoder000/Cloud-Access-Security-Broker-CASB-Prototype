# CloudShield AI

**An Intelligent Cloud Access Security Broker for Threat Detection, Data Loss Prevention and Automated Incident Management**

Final-year capstone | December 2026 | Local academic prototype

CloudShield AI extends a Flask-based CASB simulation with behavioral analytics, document inspection, SOC monitoring, persistent incident response, reporting and application hardening. It does not connect to production cloud providers or certify compliance.

## Features

- Hybrid Isolation Forest and rule-based detection; dynamic 0–100 behavioral risk recommendations.
- PDF, DOCX, TXT and CSV inspection (5 MB); pattern detection, Luhn and Verhoeff validation.
- Role-based access, confidential sharing restrictions, simulated malware and abuse prevention.
- SOC charts, cloud posture checks, remediation, audit trail.
- SQLite incident lifecycle and history; administrator-only PDF/CSV reports.
- Password hashing, persistent signing key, session protection, CSRF and nonce-based CSP.

## Architecture

![Logical architecture](diagrams/01_architecture.svg)

## Run locally

```bash
git clone https://github.com/lakshyacoder000/Cloud-Access-Security-Broker-CASB-Prototype.git
cd Cloud-Access-Security-Broker-CASB-Prototype
git checkout casb-ai-upgrade
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python app.py
```

Open http://127.0.0.1:5001/. The final tested local environment used Python 3.14 and Werkzeug 3.1.9. Confirm the final security-hardening commit is pushed before cloning. Use the existing local demo accounts (see the application's demo login instructions); never deploy these known credentials.

## Dashboards

| Route | Purpose |
|---|---|
| `/` | SOC overview and permitted file operations |
| `/ai-dashboard` | Administrator behavioral analytics |
| `/dlp-dashboard` | Document inspection for authorized users |
| `/incident-dashboard` | Administrator incident response |
| `/report-dashboard` | Administrator reporting |
| `/api/reports/pdf` | PDF assessment download |
| `/api/reports/incidents.csv` | Incident metadata CSV |

## Reproduce evaluation

```bash
python ml_engine.py
python -m unittest discover -v
python -m pip check
```

Synthetic dataset: 3,000 training, 1,000 test samples (500 normal, 500 anomalous).

| Approach | Accuracy | Precision | Recall | F1 | FPR |
|---|---:|---:|---:|---:|---:|
| Rules | 73.80% | 100.00% | 47.60% | 64.50% | 0.00% |
| Isolation Forest | 64.20% | 97.97% | 29.00% | 44.75% | 0.60% |
| Hybrid | 86.20% | 99.18% | 73.00% | 84.10% | 0.60% |

Final installer validation: **66 tests passed**, isolated application smoke checks passed, no broken dependencies. Live missing-CSRF request returned 403. These results do not establish production accuracy or complete security coverage.

## Modules

`app.py` (routes and policy), `ml_engine.py`, `risk_engine.py`, `ai_integration.py`, `dlp_engine.py`, `dlp_integration.py`, `incident_engine.py`, `incident_integration.py`, `report_engine.py`, `report_integration.py`, `security_hardening.py`, `templates/`, `static/`, and `test_*.py`.

## Demo sequence

Sign in as admin; inspect synthetic confidential document; attempt prohibited public sharing; run built-in local security simulations; inspect incident history; remediate posture; generate reports. Keep AI dashboard open during the 60-second risk window.

## Security and limitations

Local HTTP only by default; HTTPS and real identity management are required for production. Demo users/files/activity/audit data are in memory; incident records persist in SQLite. The final read-only query found 24 incidents but a browser displayed INC-000043; verify the active database before quoting an incident total. Do not commit SQLite databases, generated reports, private documents or `data/.cloudshield_secret`. Image-only PDFs, real cloud integrations, incident correlation, full malware scanning and independent production evaluation are outside scope.

## References

- [Liu, Ting & Zhou (2008), Isolation Forest, ICDM, DOI 10.1109/ICDM.2008.17](https://doi.org/10.1109/ICDM.2008.17)
- [scikit-learn, IsolationForest API](https://scikit-learn.org/stable/modules/generated/sklearn.ensemble.IsolationForest.html)
- [Flask, Security Considerations](https://flask.palletsprojects.com/en/stable/web-security/)
- [OWASP, CSRF Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html)
- [OWASP, File Upload Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html)
- [Werkzeug, Security Helpers](https://werkzeug.palletsprojects.com/en/stable/utils/#module-werkzeug.security)
- [SQLite, Foreign Key Support](https://www.sqlite.org/foreignkeys.html)
