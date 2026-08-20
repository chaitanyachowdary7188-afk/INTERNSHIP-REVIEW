# 🛡️ AI URL Safety Checker

A modern desktop application built with **Python** and **Tkinter** that analyzes URLs for potential security threats using a combination of rule-based scoring and a lightweight Machine Learning model (Decision Tree classifier).

![Python](https://img.shields.io/badge/Python-3.8+-blue.svg)
![Tkinter](https://img.shields.io/badge/GUI-Tkinter-green.svg)
![License](https://img.shields.io/badge/License-Educational-yellow.svg)

## ✨ Features

- **Dark Cybersecurity Theme** — Professional, visually appealing interface
- **URL Analysis** — Extracts security-relevant features from URLs
- **Rule-Based Scoring** — Evaluates 9+ risk factors
- **ML Prediction** — Decision Tree classifier trained on synthetic data
- **Risk Score Meter** — Visual gauge from 0 (Safe) to 100 (Malicious)
- **PDF Reports** — Export detailed analysis reports
- **GPU Detection** — Detects NVIDIA CUDA via PyTorch
- **Color-Coded Results** — Green (Safe), Yellow (Suspicious), Red (Malicious)

## 📂 Project Structure

```
ai-url-safety-checker/
├── main.py            # Main application (GUI)
├── analyzer.py        # URL analysis engine (features + ML)
├── utils.py           # Utility functions (GPU, colors, validation)
├── report.py          # PDF report generator
├── requirements.txt   # Python dependencies
├── assets/            # Static assets (icons, images)
│   └── README.md
├── reports/           # Generated PDF reports (auto-created)
└── README.md          # This file
```

## 🚀 Quick Start

### 1. Clone or download the project

### 2. Install dependencies
```bash
pip install -r requirements.txt
```

### 3. Run the application
```bash
python main.py
```

## 📦 Dependencies

| Package       | Purpose                          |
|---------------|----------------------------------|
| `fpdf2`       | PDF report generation            |
| `torch`       | GPU (CUDA) detection             |
| `scikit-learn` | Decision Tree ML model          |
| `numpy`       | Numerical operations             |

> **Note:** Tkinter comes pre-installed with Python on most systems.

## 🔍 How It Works

### Feature Extraction
The analyzer extracts these features from each URL:
- HTTPS status
- IP address detection
- URL length
- Dot and special character count
- Subdomain count
- Suspicious keywords (login, verify, payment, etc.)
- `@` symbol presence
- Non-standard port detection

### Scoring System
Each detected risk factor adds points to the risk score:
- Missing HTTPS: **+15**
- IP as domain: **+25**
- Suspicious keywords: **+8 each** (max 40)
- Long URL (>75 chars): **+10**
- Very long URL (>150 chars): **+20**
- `@` symbol: **+15**
- Non-standard port: **+10**
- Excessive subdomains: **+10**

### Classification
| Risk Score | Classification |
|-----------|---------------|
| 0–20      | ✅ SAFE        |
| 21–55     | ⚠️ SUSPICIOUS  |
| 56–100    | 🚨 MALICIOUS   |

## 📄 PDF Reports

Click **Export PDF Report** after analysis to generate a professional PDF containing:
- URL and analysis timestamp
- All detected features
- Risk score and classification
- Detailed risk reasons
- Security recommendation

Reports are saved in the `reports/` directory.

## ⚠️ Disclaimer

This application is built for **educational purposes** (college project). It uses a simplified rule-based model and a lightweight ML classifier trained on synthetic data. **Do not rely on this tool for real-world security decisions.**

## 📝 License

This project is for educational use only.
