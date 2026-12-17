# Intelligent Network Threat Detection System (NIDS)

A FastAPI web application for labelled CSV dataset upload, preprocessing, Random Forest model training, traffic classification, event history, evaluation metrics and CSV reporting.

## Requirements
- Python 3.10–3.12 recommended
- VS Code (optional)

## Run on Windows PowerShell
```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
python -m uvicorn main:app --reload
```
Open http://127.0.0.1:8000 and http://127.0.0.1:8000/docs.

## Workflow
1. Open Dataset page and upload a labelled CSV.
2. The target column must be named `Label` or `class` (case-sensitive variants are supported).
3. Select Train Model.
4. Upload a separate CSV on the Analyze page to predict labels.
5. Review alerts, evaluation metrics and download the CSV report.

## Dataset guidance
Use a reputable, properly licensed dataset such as CIC-IDS2017 or UNSW-NB15. Dataset schemas vary. Ensure the label column contains at least two classes. Keep a separate holdout dataset for realistic testing.

## Important limitations
- This project performs machine-learning analysis on uploaded CSV rows. It does not automatically sniff live network packets.
- The monitor control records a monitoring session state; it does not capture packets. Live packet capture requires OS-specific permissions, network interface selection, and additional validation.
- IP fields are displayed when the uploaded CSV contains recognizable IP column names. Model features are aligned to the columns used during training.
- Risk scores and severity in this starter implementation are simple demonstration mappings, not calibrated enterprise risk ratings.
- Do not use this prototype as the sole security control in a production network.
