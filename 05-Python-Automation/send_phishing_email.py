import smtplib
from email.message import EmailMessage

SMTP_HOST = "127.0.0.1"
SMTP_PORT = 1025

msg = EmailMessage()
msg["From"] = "it-support@example.test"
msg["To"] = "analyst@example.test"
msg["Subject"] = "URGENT: Your Account Will Be Suspended!"

msg.set_content("""
Hello User,

We detected unusual activity on your account.

Your account access will be suspended today.

Please review your account using this training link:
http://login.example.test/verify

Regards,
IT Support Team
""")

with smtplib.SMTP(SMTP_HOST, SMTP_PORT) as server:
    server.send_message(msg)

print("[+] Simulated phishing email sent to Mailpit!")