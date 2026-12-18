
# Phishing Email Detection Tool

## About the Project

The Phishing Email Detection Tool is a beginner-friendly cybersecurity project developed using Python.

It analyses email content to identify potentially suspicious phrases and unsafe URL characteristics. It then calculates a risk score and classifies the email as LOW, MEDIUM, or HIGH risk.

The tool also generates a text-based analysis report for each email.

## Objectives

- Identify suspicious phrases commonly used in phishing emails.
- Extract URLs from email content.
- Detect potentially suspicious URL characteristics.
- Calculate a risk score.
- Classify emails according to their risk level.
- Generate automated analysis reports.


## Features

- Suspicious phrase detection using keyword matching.
- Automatic URL extraction from email content.
- Detection of unencrypted HTTP links.
- Identification of common URL shorteners.
- Detection of IP addresses used as URL domains.
- Risk scoring system (0–100).
- LOW, MEDIUM, and HIGH risk classification.
- Automatic text report generation.
- Automated testing using Python unittest.

## Technologies Used

| Technology | Purpose |
|---|---|
| Python | Main programming language |
| Regular Expressions (re) | URL extraction and pattern matching |
| unittest | Automated testing |
| VS Code | Development environment |
| Git | Version control |
| GitHub | Project hosting |


## How It Works

1. The user enters an email's content.
2. The program searches for suspicious phrases.
3. URLs are extracted from the email.
4. Extracted URLs are checked for warning signs, such as HTTP connections, URL shorteners, and IP-based domains.
5. A risk score is calculated.
6. The email is classified as LOW, MEDIUM, or HIGH risk.
7. An analysis report is automatically generated and saved in the reports folder.

## How to Run the Project

### Requirements

- Python 3 installed
- Visual Studio Code (recommended)

### Steps

1. Clone or download this repository.
2. Open the project folder in VS Code.
3. Open the terminal.
4. Run the following command:

```bash
python phishing_detector.py
```

5. Enter the email content when prompted.
6. View the analysis results in the terminal.
7. Find the generated report inside the reports folder.

### Run Automated Tests

Execute:

```bash
python -m unittest test_phishing_detector.py -v
```


## Testing Results

The project includes automated unit tests using Python's built-in unittest framework.

The following areas have been tested:

- Suspicious phrase detection
- Risk score calculation
- Risk classification
- URL extraction
- Handling emails without URLs
- HTTP URL detection
- URL shortener detection

**Automated Test Results: 7/7 tests passed.**

## Limitations

- Detection is based on predefined suspicious phrases.
- New or unfamiliar phishing techniques may not be detected.
- Legitimate emails may sometimes receive a medium or high risk score.
- The tool does not verify URLs against live threat intelligence databases.
- A high-risk score indicates warning signs, not confirmed phishing.

## Future Improvements

- Integrate URL reputation checking.
- Improve detection using machine learning.
- Add email file upload support.
- Develop a graphical user interface.
- Improve detection of suspicious links and domain spoofing.

## Disclaimer

This project is developed for educational and cybersecurity learning purposes. It should not be used as the sole method for determining whether an email is safe or malicious.
