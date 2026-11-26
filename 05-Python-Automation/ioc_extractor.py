
from email import policy
from email.parser import BytesParser
from urllib.parse import urlparse
from datetime import datetime
import re
import os
import ipaddress
import csv

print("\n========== IOC EXTRACTOR ==========")

print("1. Extract IOCs from Benign Email")
print("2. Extract IOCs from Phishing Email")

choice = input("\nSelect an option (1 or 2): ")

if choice == "1":
    email_file = "../02-Email-Samples/benign/benign-email-001.eml"
elif choice == "2":
    email_file = "../02-Email-Samples/phishing/phishing-email-001.eml"
else:
    print("[!] Invalid choice.")
    raise SystemExit

if not os.path.exists(email_file):
    print("[!] Email file not found:", email_file)
    raise SystemExit

with open(email_file, "rb") as file:
    msg = BytesParser(policy=policy.default).parse(file)

# Extract email body
body = ""

if msg.is_multipart():
    for part in msg.walk():
        if part.get_content_type() == "text/plain":
            body += part.get_content()
else:
    body = msg.get_content()

# Extract URLs
urls = re.findall(r'https?://[^\s<>"\']+', body)

# Extract email addresses
email_addresses = re.findall(
    r'[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}',
    body + " " + str(msg.get("From", "")) + " " + str(msg.get("To", ""))
)

# Extract domains from URLs and email addresses
domains = set()

for url in urls:
    hostname = urlparse(url).hostname
    if hostname:
        domains.add(hostname.lower())

for address in email_addresses:
    domain = address.split("@")[-1]
    domains.add(domain.lower())

# Extract and validate IPv4 addresses
possible_ips = re.findall(
    r'\b(?:\d{1,3}\.){3}\d{1,3}\b',
    body
)

valid_ips = set()

for ip in possible_ips:
    try:
        ipaddress.ip_address(ip)
        valid_ips.add(ip)
    except ValueError:
        pass

# Display results
print("\n========== EXTRACTED IOCs ==========")

print("\nURLs:")
for item in sorted(set(urls)):
    print("-", item)
if not urls:
    print("[+] No URLs found.")

print("\nDomains:")
for item in sorted(domains):
    print("-", item)
if not domains:
    print("[+] No domains found.")

print("\nEmail Addresses:")
for item in sorted(set(email_addresses)):
    print("-", item)
if not email_addresses:
    print("[+] No email addresses found.")

print("\nIP Addresses:")
for item in sorted(valid_ips):
    print("-", item)
if not valid_ips:
    print("[+] No IPv4 addresses found.")

print("\n========== EXTRACTION COMPLETE ==========")

# Generate IOC investigation report

report_folder = "../06-Incident-Reports"
os.makedirs(report_folder, exist_ok=True)

ioc_records = []

# Record URLs
for url in sorted(set(urls)):
    ioc_records.append([
        url,
        "URL",
        "Email body",
        "Extracted from email",
        "Not validated - training sample"
    ])

# Record domains
for domain in sorted(domains):
    ioc_records.append([
        domain,
        "Domain",
        "Email URL or email address",
        "Extracted from email",
        "Not validated - training sample"
    ])

# Record email addresses
for address in sorted(set(email_addresses)):
    ioc_records.append([
        address,
        "Email Address",
        "Email headers or body",
        "Extracted from email",
        "Not validated - training sample"
    ])

# Record IP addresses
for ip in sorted(valid_ips):
    ioc_records.append([
        ip,
        "IPv4 Address",
        "Email body",
        "Extracted from email",
        "Not validated - training sample"
    ])

sample_type = "phishing" if choice == "2" else "benign"
timestamp = datetime.now().strftime("%Y%m%d-%H%M%S")

report_path = os.path.join(
    report_folder,
    f"IOC-REPORT-{sample_type}-{timestamp}.csv"
)

with open(report_path, "w", newline="", encoding="utf-8") as csvfile:
    writer = csv.writer(csvfile)

    writer.writerow([
        "Indicator",
        "IOC Type",
        "Source",
        "Observation",
        "Investigation Status"
    ])

    writer.writerows(ioc_records)

print("\n========== IOC REPORT GENERATION ==========")
print("[+] IOC report generated successfully!")
print("Report location:", report_path)
print("Total indicators recorded:", len(ioc_records))
