# Email Threat Detection & Phishing Investigation Lab

## Project Overview

This project is a hands-on Security Operations Center (SOC) learning lab focused on email threat detection and phishing investigation.

The lab uses simulated benign and phishing emails to practice email analysis, identify suspicious indicators, extract Indicators of Compromise (IOCs), and generate automated investigation reports using Python.

The environment is built using Mailpit to capture test emails locally, allowing email security investigation without sending messages to real recipients.

## Objectives

- Understand email structure and headers.
- Investigate simulated phishing emails.
- Identify suspicious email characteristics.
- Examine sender and recipient information.
- Review SPF, DKIM, and DMARC-related authentication observations.
- Extract URLs, domains, email addresses, and IP addresses.
- Automate basic email analysis using Python.
- Generate structured SOC investigation reports.
- Practice documenting findings like a SOC analyst.

## Tools & Technologies

| Tool | Purpose |
|---|---|
| Python 3 | Email analysis and IOC extraction |
| Mailpit | Local email testing environment |
| VS Code | Code editing |
| Terminal | Running scripts |
| Git & GitHub | Version control and project sharing |

## Project Structure

```text
Email-Threat-Detection-Lab/
│
├── 01-Lab-Setup/
│   └── screenshots/
│
├── 02-Email-Samples/
│   ├── benign/
│   └── phishing/
│
├── 03-Email-Analysis/
│
├── 04-IOC-Analysis/
│
├── 05-Python-Automation/
│
├── 06-Incident-Reports/
│
├── 07-Evidence/
│   └── screenshots/
│
└── README.md
```

## Lab Activities

### 1. Local Email Lab Setup
- Configured Mailpit for local email testing.
- Used a local SMTP service to capture simulated emails.
- Accessed captured messages through the Mailpit web interface.

### 2. Email Investigation
- Created benign and simulated phishing emails.
- Examined email headers and raw email content.
- Reviewed sender, recipient, subject, and delivery information.

### 3. Python Email Analysis
- Developed a Python script to parse email files.
- Extracted sender and recipient information.
- Identified suspicious keywords.
- Extracted URLs and examined basic URL characteristics.
- Generated automated text-based investigation reports.

### 4. IOC Extraction
- Developed a Python IOC extraction script.
- Extracted URLs, domains, email addresses, and IPv4 addresses.
- Exported extracted indicators into CSV format.

### 5. Investigation Documentation
- Created email investigation reports.
- Documented suspicious observations and authentication-header findings.
- Saved screenshots as evidence of lab activities.

## Python Scripts

| Script | Function |
|---|---|
| `send_test_email.py` | Sends a simulated benign email |
| `send_phishing_email.py` | Sends a simulated phishing email |
| `email_analyzer.py` | Performs basic email analysis and generates a text report |
| `ioc_extractor.py` | Extracts IOCs and generates a CSV report |

## Sample Investigation Findings

The simulated phishing email contained:

- Urgent account suspension language.
- Suspicious account verification wording.
- A URL using HTTP.
- Login and verification-related URL keywords.

Example simulated URL:

`http://login.example.test/verify`

Extracted indicators included:
- URL
- Domain
- Sender email address
- Recipient email address

These indicators were extracted for training purposes and were not validated against external threat-intelligence sources.

## Important Limitations

- This project uses synthetic training emails.
- Detection is based on basic Python parsing and heuristic checks.
- Suspicious indicators do not independently prove malicious activity.
- SPF, DKIM, and DMARC results are not validated by this local Mailpit environment.
- Missing authentication headers must not be interpreted as authentication failure.
- No production email gateway or enterprise SIEM integration is implemented.

## Learning Outcomes

Through this project, I gained practical exposure to:

- Email header investigation.
- Basic phishing detection techniques.
- Email parsing with Python.
- IOC extraction and classification.
- Basic URL analysis.
- Automated report generation.
- SOC investigation documentation.

## Disclaimer

This project was developed for educational and cybersecurity training purposes only.

All emails and indicators used in this lab are simulated. No real phishing campaigns or unauthorized activities were conducted.

## Author

Aspiring SOC Analyst | Cybersecurity Enthusiast

This project demonstrates my hands-on learning in email threat detection, phishing investigation, and Python-based security automation.