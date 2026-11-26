
import smtplib
from email.message import EmailMessage

# Mailpit SMTP configuration
SMTP_HOST = "127.0.0.1"
SMTP_PORT = 1025

# Create a test email
msg = EmailMessage()

msg["From"] = "security@example.test"
msg["To"] = "analyst@example.test"
msg["Subject"] = "Test Email - SOC Investigation Lab"

msg.set_content("""
Hello SOC Analyst,

This is a simulated email for our Email Threat Detection Lab.

Purpose:
- Test local email delivery.
- Practice email analysis.
- Understand email headers.

This is a harmless training email.

Regards,
SOC Training Lab
""")

# Send email to Mailpit
with smtplib.SMTP(SMTP_HOST, SMTP_PORT) as server:
    server.send_message(msg)

print("[+] Test email successfully sent to Mailpit!")
