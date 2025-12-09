# 🔒 NIST NVD Information Extraction System

A comprehensive NLP-based system for extracting structured security information from the **NIST National Vulnerability Database (NVD)**.

## 📋 Overview

This project implements an end-to-end pipeline for:

1. **Data Retrieval** - Fetching CVE data from the NIST NVD API
2. **Preprocessing** - Text cleaning, tokenization, and normalization
3. **NLP Analysis** - Entity extraction using pattern matching and spaCy
4. **Information Extraction** - Structured extraction of security-relevant data
5. **Visualization** - Interactive Streamlit web interface

## 🎯 Extracted Information

The system extracts:

- **🖥️ Environments/Operating Systems** - Windows, Linux, macOS, Cloud, IoT, etc.
- **🎯 Attack Vectors** - Network, Local, Adjacent Network, Physical
- **🔐 Prerequisites** - Authentication requirements, privileges needed, user interaction
- **⚠️ Potential Impacts** - RCE, DoS, Information Disclosure, Privilege Escalation
- **🐛 Vulnerability Types** - Buffer Overflow, SQL Injection, XSS, etc.
- **📦 Affected Products** - Parsed from CPE data

## 🚀 Quick Start

### 1. Install Dependencies

```bash
# Create virtual environment (recommended)
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate

# Install requirements
pip install -r requirements.txt

# Download spaCy model
python -m spacy download en_core_web_sm

# Download NLTK data (done automatically on first run)
```

### 2. Run the Application

#### Option A: Streamlit Web Interface (Recommended)

```bash
streamlit run streamlit_app.py
```

Then open http://localhost:8501 in your browser.

#### Option B: Command Line Interface

```bash
# Interactive mode
python main.py

# Extract specific CVE
python main.py --cve CVE-2021-44228

# Search by keyword
python main.py --keyword "SQL injection" --max 10

# Get recent CVEs
python main.py --recent 7 --max 20

# Filter by severity
python main.py --severity CRITICAL --max 10

# Start web interface
python main.py --web
```

## 📁 Project Structure

```
NLP/
├── config.py                 # Configuration settings
├── data_retrieval.py         # NIST NVD API client
├── preprocessing.py          # Text preprocessing pipeline
├── nlp_model.py             # NLP entity recognition
├── information_extractor.py  # Main extraction logic
├── main.py                   # CLI entry point
├── streamlit_app.py          # Streamlit web interface
├── requirements.txt          # Python dependencies
├── README.md                 # This file
├── output/                   # Saved extraction results
└── cache/                    # Cached API responses
```

## 🔑 API Key (Optional)

For higher rate limits, get a free NIST API key:
https://nvd.nist.gov/developers/request-an-api-key

Set it as an environment variable:
```bash
export NIST_API_KEY=your-api-key-here
```

Or create a `.env` file:
```
NIST_API_KEY=your-api-key-here
```

## 📊 Features

### Streamlit Web Interface
- **Single CVE Lookup** - Extract detailed information for any CVE
- **Keyword Search** - Find vulnerabilities by description keywords
- **Recent CVEs** - Browse recently published vulnerabilities
- **Severity Filter** - Filter by CRITICAL, HIGH, MEDIUM, LOW
- **Interactive Charts** - Severity distribution, attack vectors
- **Export Results** - Download as JSON

### NLP Capabilities
- Pattern-based entity extraction for security terms
- spaCy integration for named entity recognition
- CVSS metric analysis and interpretation
- CPE parsing for affected product identification

## 📝 Example Output

```
======================================================================
CVE: CVE-2021-44228
======================================================================

📊 CVSS Score: 10.0 (CRITICAL)
   CRITICAL RISK (10.0/10): This vulnerability poses an immediate and 
   severe threat. Immediate patching is strongly recommended.

🖥️  Environments/Operating Systems:
   • Linux: ['linux']
   • Windows: ['windows']

🎯 Attack Vectors:
   • CVSS Vector: NETWORK
   • Complexity: LOW
   Summary: This vulnerability can be exploited remotely over the network 
   with low complexity.

🔐 Prerequisites:
   • Privileges Required: NONE
   • User Interaction: NONE
   Summary: No authentication required. no user interaction needed.

⚠️  Potential Impacts:
   • Confidentiality: HIGH
   • Integrity: HIGH
   • Availability: HIGH
   Summary: Successful exploitation may result in: complete loss of 
   confidentiality, complete loss of integrity, complete denial of service.
```

## 🛠️ Technologies Used

- **Python 3.8+**
- **Streamlit** - Interactive web interface
- **spaCy** - NLP processing
- **NLTK** - Text preprocessing
- **Plotly** - Data visualization
- **Requests** - API communication
- **Pandas** - Data manipulation

## 📜 License

MIT License

## 🙏 Acknowledgments

- [NIST National Vulnerability Database](https://nvd.nist.gov/)
- [spaCy](https://spacy.io/)
- [Streamlit](https://streamlit.io/)

