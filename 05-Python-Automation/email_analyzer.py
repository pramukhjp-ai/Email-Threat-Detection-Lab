


from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from urllib.parse import urlparse
from datetime import datetime
import re
import os
import ipaddress

print("\n========== EMAIL THREAT ANALYZER ==========")

print("1. Analyze Benign Email")
print("2. Analyze Phishing Email")

choice = input("\nSelect an option (1 or 2): ")

if choice == "1":
    EMAIL_FILE = "../02-Email-Samples/benign/benign-email-001.eml"
elif choice == "2":
    EMAIL_FILE = "../02-Email-Samples/phishing/phishing-email-001.eml"
else:
    print("Invalid choice.")
    raise SystemExit

if not os.path.exists(EMAIL_FILE):
    print("[!] Email file not found:", EMAIL_FILE)
    raise SystemExit

with open(EMAIL_FILE, "rb") as file:
    msg = BytesParser(policy=policy.default).parse(file)

print("\n========== EMAIL AUTHENTICATION ANALYSIS ==========")

# Extract authentication-related headers
auth_results = msg.get_all("Authentication-Results", [])
received_spf = msg.get_all("Received-SPF", [])
dkim_signatures = msg.get_all("DKIM-Signature", [])

# Authentication-Results
if auth_results:
    for result in auth_results:
        print("Authentication-Results:", result)
else:
    print("Authentication-Results: Not present")

# SPF
if received_spf:
    for result in received_spf:
        print("Received-SPF:", result)
else:
    print("Received-SPF: Not present")

# DKIM
if dkim_signatures:
    print("DKIM-Signature: Present")
else:
    print("DKIM-Signature: Not present")

print("Note: Missing headers do not mean authentication failed.")



sender_name, sender_email = parseaddr(msg.get("From", ""))
recipient_name, recipient_email = parseaddr(msg.get("To", ""))

subject = msg.get("Subject", "Not available")


print("\n========== EMAIL DETAILS ==========")
print("Sender Display Name:", sender_name or "Not provided")
print("Sender Email Address:", sender_email or "Not available")
print("Recipient:", recipient_email or "Not available")
print("Subject:", subject)

body = ""

if msg.is_multipart():
    for part in msg.walk():
        if part.get_content_type() == "text/plain":
            body += part.get_content()
else:
    body = msg.get_content()

keywords = [
    "urgent",
    "suspended",
    "unusual activity",
    "verify your account",
    "password",
    "click here"
]

content = (subject + " " + body).lower()
found_keywords = []

print("\n========== SENDER IDENTITY ANALYSIS ==========")

if sender_name:
    print("Display Name:", sender_name)
else:
    print("Display Name: Not provided")

print("Email Address:", sender_email)

if sender_email:
    sender_domain = sender_email.split("@")[-1]
    print("Sender Domain:", sender_domain)

print("\n========== KEYWORD ANALYSIS ==========")

for keyword in keywords:
    if keyword in content:
        found_keywords.append(keyword)
        print("[!] Suspicious keyword:", keyword)

if not found_keywords:
    print("[+] No suspicious keywords found.")

urls = re.findall(r'https?://[^\s<>"\']+', body)


print("\n========== URL ANALYSIS ==========")

# Common URL shortener domains
shorteners = [
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "is.gd",
    "ow.ly"
]

# Keywords that may appear in phishing URLs
suspicious_words = [
    "login",
    "verify",
    "secure",
    "account",
    "update",
    "password"
]

for url in urls:
    print("\nURL:", url)

    parsed_url = urlparse(url)
    domain = parsed_url.hostname

    print("Domain:", domain or "Not available")

    if parsed_url.scheme == "https":
        print("[+] HTTPS connection")
    elif parsed_url.scheme == "http":
        print("[!] HTTP connection - not encrypted")
    else:
        print("[!] Unusual or missing URL scheme")

    # Check whether hostname is an IP address
    try:
        ipaddress.ip_address(domain)
        print("[!] URL uses an IP address")
    except (ValueError, TypeError):
        print("[+] URL does not use an IP address")

    # Check for URL shorteners
    if domain and domain.lower() in shorteners:
        print("[!] URL shortener detected")
    else:
        print("[+] No known URL shortener detected")

    # Check for suspicious keywords
    matched_words = [
        word for word in suspicious_words
        if word in url.lower()
    ]

    if matched_words:
        print("[!] Suspicious URL keywords:", ", ".join(matched_words))
    else:
        print("[+] No suspicious URL keywords found")

if not urls:
    print("[+] No URLs found.")



print("\n========== INITIAL ASSESSMENT ==========")

if found_keywords or urls:
    assessment = "Suspicious indicators detected"
    print("[!] " + assessment)
else:
    assessment = "No basic suspicious indicators detected"
    print("[+] " + assessment)


# Build the SOC investigation report
report = []

report.append("========================================")
report.append("       SOC EMAIL INVESTIGATION REPORT")
report.append("========================================")

report.append("\n1. INVESTIGATION DETAILS")
report.append("Investigation Type: Email Threat Analysis")
report.append("Date: " + datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
report.append("Email Sample: " + EMAIL_FILE)

report.append("\n2. EMAIL DETAILS")
report.append("Sender Display Name: " + (sender_name or "Not provided"))
report.append("Sender Email: " + (sender_email or "Not available"))
report.append("Sender Domain: " + (sender_domain if sender_email else "Not available"))
report.append("Recipient: " + (recipient_email or "Not available"))
report.append("Subject: " + str(subject))

report.append("\n3. EMAIL AUTHENTICATION OBSERVATIONS")

if auth_results:
    for result in auth_results:
        report.append("Authentication-Results: " + str(result))
else:
    report.append("Authentication-Results: Not present")

if received_spf:
    for result in received_spf:
        report.append("Received-SPF: " + str(result))
else:
    report.append("Received-SPF: Not present")

if dkim_signatures:
    report.append("DKIM-Signature: Present (signature not validated by this script)")
else:
    report.append("DKIM-Signature: Not present")

report.append("Note: Missing authentication headers do not mean authentication failed.")
report.append("DMARC results may be included in Authentication-Results if available.")

report.append("\n4. SUSPICIOUS KEYWORD ANALYSIS")

if found_keywords:
    for keyword in found_keywords:
        report.append("Suspicious keyword: " + keyword)
else:
    report.append("No suspicious keywords found.")

report.append("\n5. URL INVESTIGATION")

if urls:
    for url in urls:
        parsed_url = urlparse(url)
        domain = parsed_url.hostname

        report.append("\nURL: " + url)
        report.append("Domain: " + (domain or "Not available"))
        report.append("Protocol: " + (parsed_url.scheme or "Not available"))

        try:
            ipaddress.ip_address(domain)
            report.append("IP-based URL: Yes")
        except (ValueError, TypeError):
            report.append("IP-based URL: No")

        if domain and domain.lower() in shorteners:
            report.append("Known URL shortener: Yes")
        else:
            report.append("Known URL shortener: No")

        matched_words = [
            word for word in suspicious_words
            if word in url.lower()
        ]

        report.append(
            "Suspicious URL keywords: " +
            (", ".join(matched_words) if matched_words else "None")
        )
else:
    report.append("No URLs found.")

report.append("\n6. INITIAL ASSESSMENT")
report.append(assessment)

report.append("\n7. RECOMMENDED SOC ACTIONS")
if found_keywords or urls:
    report.append("- Investigate the sender and email context.")
    report.append("- Review the extracted URLs using approved security tools.")
    report.append("- Do not click suspicious links or open unexpected attachments.")
    report.append("- Escalate according to the organisation's incident response process.")
else:
    report.append("- No basic suspicious indicators were detected.")
    report.append("- Continue normal email security checks if required.")

report.append("\n8. ANALYSIS LIMITATIONS")
report.append("- This script uses basic keyword and URL heuristics.")
report.append("- It does not validate SPF, DKIM or DMARC.")
report.append("- It does not prove whether a URL or sender is malicious.")
report.append("- Findings require further investigation.")

report.append("\n========================================")
report.append("          END OF INVESTIGATION")
report.append("========================================")


# Save report in the incident reports folder
report_folder = "../06-Incident-Reports"
os.makedirs(report_folder, exist_ok=True)

sample_type = "phishing" if choice == "2" else "benign"
timestamp = datetime.now().strftime("%Y%m%d-%H%M%S")

report_file = os.path.join(
    report_folder,
    f"SOC-EMAIL-REPORT-{sample_type}-{timestamp}.txt"
)

with open(report_file, "w", encoding="utf-8") as file:
    file.write("\n".join(report))

print("\n========== REPORT GENERATION ==========")
print("[+] SOC investigation report generated successfully!")
print("Report saved at:", report_file)

print("\n========== ANALYSIS COMPLETE ==========")



