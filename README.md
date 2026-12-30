
# Windows Event Log Forensic Analyzer

A Python-based Digital Forensics and Incident Response (DFIR) tool designed to analyze Windows Event Log (EVTX) files and assist in identifying potentially suspicious activities.

## Project Overview

The Windows Event Log Forensic Analyzer is a local Streamlit application that helps security analysts examine Windows event logs through a centralized forensic investigation dashboard.

It processes EVTX files, identifies suspicious events, correlates related activities, reconstructs event timelines, and generates forensic investigation reports.

## Key Features

- **EVTX Log Parsing:** Import and extract Windows event log records.
- **Evidence Management:** Manage imported forensic evidence and verify file integrity using SHA-256 hashing.
- **Event Normalization:** Convert raw event records into a structured format.
- **Security Event Detection:** Identify potentially suspicious activities using detection rules.
- **Event Correlation:** Connect related events to support investigation.
- **Timeline Analysis:** Reconstruct event sequences based on timestamps.
- **Anomaly Detection:** Apply machine learning techniques to identify unusual event patterns.
- **MITRE ATT&CK Mapping:** Associate selected security findings with relevant MITRE ATT&CK techniques.
- **Risk Assessment:** Calculate risk scores based on identified findings.
- **Forensic Reporting:** Generate PDF reports containing investigation results.

## Technology Stack

| Technology | Purpose |
|---|---|
| Python | Core development |
| Streamlit | Interactive web interface |
| Pandas | Event data processing |
| python-evtx | Windows EVTX parsing |
| Scikit-learn | Anomaly detection |
| SHA-256 | Evidence integrity verification |
| Pytest | Unit testing |
| ReportLab | PDF report generation |

## Application Modules

- Dashboard
- Case Management
- Evidence Management
- Event Explorer
- Security Findings
- Timeline Analysis
- Digital Forensic Investigation
- Forensic Reports

## Installation

### 1. Clone the repository

```bash
git clone https://github.com/YOUR_USERNAME/Windows-DFIR-Analyzer.git
cd Windows-DFIR-Analyzer
```

### 2. Create a virtual environment

```bash
python -m venv .venv
```

### 3. Activate the virtual environment

Windows PowerShell:

```powershell
.venv\Scripts\Activate
```

### 4. Install dependencies

```bash
pip install -r requirements.txt
```

### 5. Run the application

```bash
python -m streamlit run app.py
```

Open the local URL displayed in your terminal.

## Testing

Run the automated tests using:

```bash
python -m pytest -v
```

## Investigation Workflow

1. Create an investigation case.
2. Import a Windows EVTX evidence file.
3. Verify evidence integrity.
4. Parse and normalize event records.
5. Examine security findings.
6. Analyze correlated events and timelines.
7. Review anomalies and risk assessment.
8. Generate a forensic investigation report.

## Project Scope and Limitations

This project is intended as an educational and investigative support tool.

Automated findings are indicators that require manual analyst validation. A detected event or anomaly does not independently establish that a cyberattack occurred.

## Data Privacy

This application processes forensic evidence locally. Users should handle imported logs, case records, and generated reports securely.

Private forensic evidence and investigation records are excluded from this repository.

## Author

Developed as a Cybersecurity and Digital Forensics project.

## Disclaimer

This project is developed for educational, research, and defensive cybersecurity purposes.
## Application Screenshots


flowchart TD
    A["Windows EVTX Log Upload"] --> B["EVTX Parser"]
    B --> C["Event Normalization"]
    C --> D["Analysis Engine"]

    D --> E["Rule-Based Detection"]
    D --> F["Behavioral Detection"]
    D --> G["Anomaly Detection"]

    E --> H["Event Correlation"]
    F --> H
    G --> H

    H --> I["Timeline & Attack Sequence"]
    I --> J["MITRE ATT&CK Mapping"]
    J --> K["Risk Assessment"]

    K --> L["Streamlit DFIR Dashboard"]
    K --> M["PDF Forensic Report"]

    N["Evidence Management & SHA-256 Integrity"] --> D


### 1. Dashboard
![Dashboard](screenshots/dashboard.jpeg)

### 2. Case Management
![Case Management](screenshots/Case%20Management.jpeg)

### 3. Evidence Management
![Evidence Management](screenshots/Evidence%20Management.jpeg)

### 4. Event Explorer
![Event Explorer - View 1](screenshots/event%20explorer.jpeg)

![Event Explorer - View 2](screenshots/event%20explorer%20(2).jpeg)

### 5. Security Findings
![Security Findings - View 1](screenshots/security%20finding.jpeg)

![Security Findings - View 2](screenshots/security%20finding%20(2).jpeg)

### 6. Timeline Analysis
![Timeline Analysis - View 1](screenshots/timeline%20analysis.jpeg)

![Timeline Analysis - View 2](screenshots/timeline%20analysis%20(2).jpeg)

### 7. Digital Forensic Investigation
![Investigation - View 1](screenshots/investigation.jpeg)

![Investigation - View 2](screenshots/investigation%20(2).jpeg)

### 8. Forensic Report
![Forensic Report](screenshots/forensic%20report.jpeg)