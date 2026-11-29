# CASB Prototype (Capstone)

## Setup (Windows / Mac / Linux)
1. Python 3.9+ install karo (python.org) - install ke time "Add to PATH" tick karo.
2. Folder me terminal/CMD kholo:  `cd casb_prototype`
3. (Optional) venv:  `python -m venv venv` then Windows: `venv\Scripts\activate`  |  Mac/Linux: `source venv/bin/activate`
4. `pip install -r requirements.txt`
5. `python app.py`
6. Browser me kholo: http://127.0.0.1:5000

## Demo flow (5-7 min)
1. Login `alice` -> `customers.csv` public hai (misconfiguration example).
2. Upload "Customer cards + public" -> DLP detect karke BLOCK.
3. Upload "EICAR malware" / ".exe" -> BLOCK.
4. Upload "KYC data (private)" -> allowed but labeled Confidential.
5. KYC file ko "Share with user" -> `vendor` -> BLOCK (external).
6. "Brute-force login" button -> account lock + high alert.
7. "Mass download" button -> 6th download se BLOCK.
8. Logout, login `admin` -> Dashboard, Alerts, Audit log, Compliance score.
9. "Run scan" -> risky settings -> "Fix: make private" -> compliance score badhta hai.

## Credentials
admin/Admin@123 | alice/Alice@2024! | bob/bob123 | vendor/Vendor@789
