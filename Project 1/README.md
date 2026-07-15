# 🔐 Password Strength Checker

A desktop GUI tool that checks how strong a password is in real time — built as Project 1 of the DecodeLabs Cybersecurity Industrial Training (Batch 2026).

## Description

This app evaluates a password as you type and classifies it as **Weak**, **Medium**, or **Strong** based on:

- Length (8+ characters)
- Use of numbers
- Use of symbols
- Use of uppercase letters
- Whether it's a common/leaked password (checked against a blocklist)
- Repeated or sequential character patterns (e.g. `1234`, `aaa`)

It also includes a **"Suggest a strong password"** button that generates a cryptographically secure password using Python's `secrets` module.

## Features

- Live strength meter with a 4-segment color bar (red → orange → blue)
- Checklist that ticks off requirements as they're met
- Show/hide password toggle
- Common password (leaked password) detection
- Secure password suggestion generator

## Tech Stack

- Python 3
- Tkinter (GUI)

## How to Run

```bash
python Password_Checker.py
```

No external dependencies required — uses only Python's standard library.

## Project Info

Built for the DecodeLabs Cybersecurity Industrial Training Kit (Batch 2026) — Project 1: Password Strength Checker.
