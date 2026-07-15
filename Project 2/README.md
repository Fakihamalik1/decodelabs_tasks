# Encryption & Decryption Tool

A desktop GUI tool that encrypts and decrypts text using Caesar and Vigenère ciphers — built as Project 2 of the DecodeLabs Cybersecurity Industrial Training (Batch 2026).

## Description

This app lets you encrypt plaintext into ciphertext and decrypt it back, using two classic cipher techniques:

- **Caesar Cipher** — shifts every letter by a fixed number of positions (user-chosen shift key)
- **Vigenère Cipher** — shifts each letter by an amount determined by a repeating keyword, making it stronger than a single-shift Caesar cipher

Both encrypted and decrypted output are displayed side by side, so you can confirm decryption correctly restores the original text (symmetric encryption — same key locks and unlocks).

## Features

- Switch between Caesar (shift key) and Vigenère (keyword) modes
- Handles edge cases — spaces and punctuation pass through untouched, case is preserved, alphabet wraps correctly (Z → A)
- Displays encrypted and decrypted text separately for verification
- Input validation with clear error feedback

## Tech Stack

- Python 3
- Tkinter (GUI)

## How to Run

```bash
python Encryption_Decryption.py
```

No external dependencies required — uses only Python's standard library.

## Project Info

Built for the DecodeLabs Cybersecurity Industrial Training Kit (Batch 2026) — Project 2: Basic Encryption & Decryption.
