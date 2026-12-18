
import re
import os
from datetime import datetime
from urllib.parse import urlparse

# Suspicious phrases
SUSPICIOUS_WORDS = [
    "urgent",
    "verify your account",
    "verify your identity",
    "password",
    "click here",
    "account suspended",
    "account has been compromised",
    "unusual activity",
    "won a prize",
    "bank details",
    "update your payment",
    "confirm your identity",
    "reset your password",
    "claim your reward",
    "limited time offer",
    "security alert",
    "payment failed",
    "login immediately",
    "confirm your account",
    "unauthorized access"
]

# URL shorteners
SHORTENERS = [
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "is.gd"
]


# Function 1: Detect suspicious phrases
def detect_phrases(email):
    email = email.lower()
    detected = []

    for word in SUSPICIOUS_WORDS:
        if word in email:
            detected.append(word)

    return detected


# Function 2: Extract URLs
def extract_urls(email):
    return re.findall(r'https?://\S+|www\.\S+', email)


# Function 3: Analyse URLs
def analyse_urls(urls):
    warnings = []

    for url in urls:
        clean_url = url.rstrip(".,!?;:)")

        if clean_url.startswith("www."):
            clean_url = "http://" + clean_url

        parsed = urlparse(clean_url)
        domain = parsed.netloc.lower()
        reasons = []

        if parsed.scheme == "http":
            reasons.append("Unencrypted HTTP connection")

        if any(shortener in domain for shortener in SHORTENERS):
            reasons.append("URL shortener detected")

        if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", domain):
            reasons.append("IP address used as domain")

        if reasons:
            warnings.append((url, reasons))

    return warnings


# Function 4: Calculate risk score
def calculate_risk(detected_words, suspicious_urls):
    score = len(detected_words) * 10
    score += len(suspicious_urls) * 25

    return min(score, 100)


# Function 5: Determine risk level
def get_risk_level(score):
    if score >= 60:
        return "HIGH"
    elif score >= 20:
        return "MEDIUM"
    else:
        return "LOW"


# Function 6: Generate report
def generate_report(email, detected_words, urls,
                    suspicious_urls, score, level):

    os.makedirs("reports", exist_ok=True)

    timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    filename = f"reports/analysis_report_{timestamp}.txt"

    with open(filename, "w", encoding="utf-8") as report:
        report.write("PHISHING EMAIL ANALYSIS REPORT\n")
        report.write("=" * 40 + "\n")

        report.write("\nEMAIL CONTENT:\n")
        report.write(email + "\n")

        report.write("\nSUSPICIOUS PHRASES:\n")
        report.write("\n".join(detected_words) or "None found")

        report.write("\n\nDETECTED URLS:\n")
        report.write("\n".join(urls) or "None found")

        report.write("\n\nURL WARNINGS:\n")

        for url, reasons in suspicious_urls:
            report.write(f"\n{url}\n")
            for reason in reasons:
                report.write("- " + reason + "\n")

        report.write(f"\nRISK SCORE: {score}/100\n")
        report.write(f"RISK LEVEL: {level}\n")

    return filename


# Main program
def main():
    print("================================")
    print("     PHISHING EMAIL DETECTOR")
    print("================================")

    email = input("\nEnter the email content: ")

    detected_words = detect_phrases(email)
    urls = extract_urls(email)
    suspicious_urls = analyse_urls(urls)

    score = calculate_risk(detected_words, suspicious_urls)
    level = get_risk_level(score)

    print("\n========== ANALYSIS REPORT ==========")

    print("\nSuspicious phrases:")
    print("\n".join(detected_words) or "None found")

    print("\nDetected URLs:")
    print("\n".join(urls) or "No URLs found")

    print("\nSuspicious URL warnings:")

    if suspicious_urls:
        for url, reasons in suspicious_urls:
            print("\nURL:", url)
            for reason in reasons:
                print("-", reason)
    else:
        print("No URL warning signs detected")

    print(f"\nRisk Score: {score}/100")
    print(f"Risk Level: {level}")

    filename = generate_report(
        email, detected_words, urls,
        suspicious_urls, score, level
    )

    print("\nReport saved successfully!")
    print("Location:", filename)


if __name__ == "__main__":
    main()
