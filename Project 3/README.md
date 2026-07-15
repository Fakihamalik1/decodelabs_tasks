# Phishing Awareness Analyzer

A desktop GUI tool that analyzes an email/message for phishing red flags and gives a Safe / Suspicious / Malicious verdict with a recommended action, built with Python's Tkinter.

## Description

Paste in the details of a suspicious email — sender name, sender email, subject, body, any links, and an attachment filename — and the tool runs a rule-based triage check and reports:

- A verdict: Safe, Suspicious, or Malicious
- A recommended action: Close, Warn User, or Block & Escalate
- A list of the specific red flags it found, with a plain-English explanation of why each one matters

## Red Flags It Checks For

| Category | What it looks for |
| Sender / display-name mismatch | Display name claims a known brand (e.g. "Microsoft Support") but the actual domain doesn't match, or uses a free provider like Gmail |
| Urgency / fear / authority triggers | Phrases like "urgent," "verify your account," "wire transfer," "act now" |
| Generic greetings | "Dear Customer" instead of your actual name |
| Suspicious links | Raw IP addresses, URL shorteners (bit.ly etc.), non-HTTPS links, hyphen-heavy domains, typosquatted brand names (e.g. `amaz0n.com`) |
| Dangerous attachments | Risky file extensions (`.exe`, `.iso`, `.js`, `.scr`, etc.) |

## How to Run

Requirements: Python 3.x (Tkinter comes built-in, no extra installs needed)
python phishing_awareness_analyzer.py

1. Fill in the sender name/email, subject, and body of the message you want to check
2. Paste any links found in the message (one per line)
3. Optionally add an attachment filename
4. Click Analyze Message
5. Read the verdict, recommended action, and the list of red flags found

## Example

Input: Sender "Microsoft Support" <support@logins-updates.com>, subject "Urgent: Account Security Alert", body warning the account will be locked and asking to verify immediately, a raw-IP link, and a `.iso` attachment.

Output: `Malicious → Block & Escalate` — flags the domain mismatch, urgency language, IP-based link, and dangerous attachment.

## The Golden Rule

Pause → Verify (through a separate channel) → Report. This tool automates the "Pause" step by surfacing red flags instantly — but always confirm suspicious requests through a known, separate channel before acting.

## Tech Used

- Python 3
- Tkinter (GUI)
- `re` (link/domain pattern matching)

