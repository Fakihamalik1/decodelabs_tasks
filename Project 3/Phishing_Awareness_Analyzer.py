import tkinter as tk
from tkinter import scrolledtext
import re

# ── Step 1: Shared color palette ──────────────
BG          = "#0b1120"
CARD_BG     = "#141c30"
CARD_BORDER = "#1f2a44"
ENTRY_BG    = "#0e1626"
TEXT_MAIN   = "#f5f7fa"
TEXT_SUB    = "#8b93a7"
ACCENT_BLUE = "#3b82f6"
BLUE_D      = "#2563eb"
GREEN       = "#22c55e"
ORANGE      = "#f59e0b"
RED         = "#ef4444"

FONT_TITLE  = ("Segoe UI", 15, "bold")
FONT_CARD_H = ("Segoe UI", 13, "bold")
FONT_SUB    = ("Segoe UI", 9)
FONT_LABEL  = ("Segoe UI", 10)
FONT_MONO   = ("Consolas", 10)
FONT_BTN    = ("Segoe UI", 10, "bold")


# ── Step 2: Detection rule sets ─────────────────────────────────────────
URGENCY_KEYWORDS = [
    "urgent", "immediately", "act now", "verify your account", "suspended",
    "final notice", "click here", "confirm your password", "wire transfer",
    "gift card", "update your billing", "account will be locked",
    "unusual activity", "security alert", "limited time", "act fast",
    "strictly confidential", "do not discuss", "bypass", "mfa code",
    "one-time password", "otp",
]

GENERIC_GREETINGS = [
    "dear customer", "dear user", "dear valued customer", "dear sir/madam",
    "dear account holder", "valued customer",
]

BRAND_KEYWORDS = [
    "paypal", "amazon", "microsoft", "apple", "google", "bank", "netflix",
    "it support", "it security", "hr", "human resources", "ceo", "finance",
    "chatgpt", "linkedin",
]

FREE_EMAIL_PROVIDERS = [
    "gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "icloud.com",
    "protonmail.com", "aol.com",
]

URL_SHORTENERS = ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly", "rb.gy"]

DANGEROUS_EXTENSIONS = [".exe", ".scr", ".js", ".vbs", ".bat", ".iso", ".jar", ".ps1", ".hta", ".lnk"]

IP_PATTERN = re.compile(r"https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}")


# ── Step 3: Analysis logic (pure string handling / condition checks) ───
def analyze_message(sender_name, sender_email, subject, body, links_raw, attachment):
    flags = []  # list of (severity, message) — severity: "high" | "med" | "low"

    text = f"{subject}\n{body}".lower()
    sender_name_l = sender_name.lower().strip()
    sender_email_l = sender_email.lower().strip()
    domain = sender_email_l.split("@")[-1] if "@" in sender_email_l else ""

    # -- 1. Sender / display-name mismatch --
    claimed_brand = next((b for b in BRAND_KEYWORDS if b in sender_name_l), None)
    if claimed_brand:
        if domain in FREE_EMAIL_PROVIDERS:
            flags.append(("high",
                f"Display name claims to be '{sender_name}' but the email uses a free "
                f"provider ({domain}) — real organizations don't send official mail from Gmail/Yahoo."))
        elif claimed_brand not in domain and domain:
            flags.append(("high",
                f"Display name says '{sender_name}' but the sending domain ({domain}) "
                f"doesn't match — classic display-name spoofing."))

    # -- 2. Urgency / fear / authority trigger keywords --
    matched_kw = [kw for kw in URGENCY_KEYWORDS if kw in text]
    if matched_kw:
        shown = ", ".join(f"'{k}'" for k in matched_kw[:5])
        severity = "high" if len(matched_kw) >= 3 else "med"
        flags.append((severity,
            f"Contains urgency/fear/authority trigger phrases ({shown}) — designed to "
            f"make you act before you think."))

    # -- 3. Generic greeting --
    if any(g in text for g in GENERIC_GREETINGS):
        flags.append(("low",
            "Uses a generic greeting ('Dear Customer' etc.) instead of your name — "
            "mass phishing rarely personalizes this."))

    # -- 4. Links --
    links = [l.strip() for l in links_raw.splitlines() if l.strip()]
    for link in links:
        link_l = link.lower()
        if IP_PATTERN.match(link_l):
            flags.append(("high", f"Link uses a raw IP address instead of a domain: {link}"))
        if any(short in link_l for short in URL_SHORTENERS):
            flags.append(("med", f"Link uses a URL shortener that hides the real destination: {link}"))
        if link_l.startswith("http://"):
            flags.append(("med", f"Link is not using HTTPS (unencrypted): {link}"))
        if link_l.count("-") >= 3:
            flags.append(("med", f"Link has an unusually hyphen-heavy domain (common lookalike trick): {link}"))
        if re.search(r"(amaz[o0]n|payp[a4]l|g[o0]{2}gle|micr[o0]s[o0]ft)", link_l) and \
           not re.search(r"//(www\.)?(amazon\.com|paypal\.com|google\.com|microsoft\.com)", link_l):
            flags.append(("high", f"Link looks like a brand name but isn't the real domain (typosquatting): {link}"))

    # -- 5. Attachment --
    if attachment:
        att_l = attachment.lower().strip()
        if any(att_l.endswith(ext) for ext in DANGEROUS_EXTENSIONS):
            flags.append(("high", f"Attachment '{attachment}' has a dangerous file extension."))

    # -- Verdict --
    high_count = sum(1 for sev, _ in flags if sev == "high")
    total = len(flags)
    if total == 0:
        verdict, action = "Safe", "Close"
    elif high_count >= 1 or total >= 3:
        verdict, action = "Malicious", "Block & Escalate"
    else:
        verdict, action = "Suspicious", "Warn User"

    return verdict, action, flags


# ── Step 4: Main App ────────────────────────────────────────────────────
class PhishingAnalyzerApp:
    def __init__(self, root):
        self.root = root
        root.title("Phishing Awareness Analyzer")
        root.configure(bg=BG)
        root.geometry("620x800")
        root.resizable(False, False)

        tk.Label(root, text="Phishing Awareness Analyzer",
                 bg=BG, fg=TEXT_MAIN, font=FONT_TITLE).pack(pady=(18, 10))

        card = tk.Frame(root, bg=CARD_BG, highlightbackground=CARD_BORDER,
                         highlightthickness=1)
        card.pack(padx=20, pady=(0, 20), fill="both", expand=True)

        pad = {"padx": 18, "pady": (10, 2)}

        tk.Label(card, text="Analyze a Message", bg=CARD_BG, fg=TEXT_MAIN,
                  font=FONT_CARD_H).pack(anchor="w", **pad)
        tk.Label(card, text="Paste the email details below and check for red flags.",
                  bg=CARD_BG, fg=TEXT_SUB, font=FONT_SUB).pack(anchor="w", padx=18)

        # -- Sender name / email row --
        row = tk.Frame(card, bg=CARD_BG)
        row.pack(fill="x", padx=18, pady=(12, 4))
        self.sender_name = self._labeled_entry(row, "Sender Display Name", side="left", width=26)
        self.sender_email = self._labeled_entry(row, "Sender Email Address", side="left", width=26)

        # -- Subject --
        self.subject = self._labeled_entry(card, "Subject Line", width=60, full=True)

        # -- Body --
        tk.Label(card, text="Message Body", bg=CARD_BG, fg=TEXT_MAIN, font=FONT_LABEL)\
            .pack(anchor="w", padx=18, pady=(10, 2))
        self.body_text = tk.Text(card, font=FONT_MONO, bd=0, bg=ENTRY_BG, fg=TEXT_MAIN,
                                  insertbackground=TEXT_MAIN, height=5, wrap="word")
        self.body_text.pack(fill="x", padx=18)

        # -- Links --
        tk.Label(card, text="Links found in the message (one per line, optional)",
                  bg=CARD_BG, fg=TEXT_MAIN, font=FONT_LABEL).pack(anchor="w", padx=18, pady=(10, 2))
        self.links_text = tk.Text(card, font=FONT_MONO, bd=0, bg=ENTRY_BG, fg=TEXT_MAIN,
                                   insertbackground=TEXT_MAIN, height=3, wrap="word")
        self.links_text.pack(fill="x", padx=18)

        # -- Attachment --
        self.attachment = self._labeled_entry(card, "Attachment Filename (optional)", width=60, full=True)

        # -- Analyze button --
        analyze_btn = tk.Button(card, text="Analyze Message", bd=0, bg=ACCENT_BLUE, fg="white",
                                 activebackground=BLUE_D, activeforeground="white", font=FONT_BTN,
                                 cursor="hand2", command=self.analyze)
        analyze_btn.pack(pady=14, ipadx=10, ipady=6)

        # -- Verdict badge --
        self.verdict_frame = tk.Frame(card, bg=CARD_BG)
        self.verdict_frame.pack(fill="x", padx=18, pady=(0, 6))
        self.verdict_label = tk.Label(self.verdict_frame, text="No analysis yet",
                                       bg=CARD_BG, fg=TEXT_SUB, font=("Segoe UI", 12, "bold"))
        self.verdict_label.pack(side="left")
        self.action_label = tk.Label(self.verdict_frame, text="",
                                      bg=CARD_BG, fg=TEXT_SUB, font=FONT_SUB)
        self.action_label.pack(side="left", padx=(12, 0))

        # -- Red flags list --
        tk.Label(card, text="Red Flags Found", bg=CARD_BG, fg=TEXT_MAIN, font=FONT_LABEL)\
            .pack(anchor="w", padx=18, pady=(6, 2))
        self.results = scrolledtext.ScrolledText(card, font=FONT_MONO, bd=0, bg=ENTRY_BG,
                                                   fg=TEXT_SUB, height=8, wrap="word", state="disabled")
        self.results.pack(fill="both", padx=18, pady=(0, 10), expand=True)
        self.results.tag_config("high", foreground=RED)
        self.results.tag_config("med", foreground=ORANGE)
        self.results.tag_config("low", foreground=TEXT_SUB)
        self.results.tag_config("clean", foreground=GREEN)

        tk.Label(card, text="Golden rule: Pause → Verify (via a separate channel) → Report.",
                  bg=CARD_BG, fg=TEXT_SUB, font=FONT_SUB).pack(anchor="w", padx=18, pady=(0, 12))

    # ── Step 5: UI helper ───────────────────────────────────────────────
    def _labeled_entry(self, parent, label, side=None, width=30, full=False):
        wrap = tk.Frame(parent, bg=CARD_BG)
        if full:
            wrap.pack(fill="x", padx=18, pady=(10, 2))
        else:
            wrap.pack(side=side, padx=(0, 16) if side == "left" else 0)
        tk.Label(wrap, text=label, bg=CARD_BG, fg=TEXT_MAIN, font=FONT_LABEL).pack(anchor="w")
        entry = tk.Entry(wrap, font=FONT_MONO, bd=0, bg=ENTRY_BG, fg=TEXT_MAIN,
                          insertbackground=TEXT_MAIN, width=width)
        entry.pack(fill="x", ipady=4)
        return entry

    # ── Step 6: Analyze handler ─────────────────────────────────────────
    def analyze(self):
        verdict, action, flags = analyze_message(
            self.sender_name.get(), self.sender_email.get(), self.subject.get(),
            self.body_text.get("1.0", "end-1c"), self.links_text.get("1.0", "end-1c"),
            self.attachment.get(),
        )

        verdict_colors = {"Safe": GREEN, "Suspicious": ORANGE, "Malicious": RED}
        color = verdict_colors[verdict]
        self.verdict_label.config(text=f"Verdict: {verdict}", fg=color)
        self.action_label.config(text=f"Recommended action: {action}", fg=TEXT_SUB)

        self.results.config(state="normal")
        self.results.delete("1.0", tk.END)
        if not flags:
            self.results.insert(tk.END, "✓ No red flags detected in the checks run.\n", "clean")
        else:
            for sev, msg in flags:
                bullet = "⚠" if sev != "low" else "•"
                self.results.insert(tk.END, f"{bullet} {msg}\n\n", sev)
        self.results.config(state="disabled")


if __name__ == "__main__":
    root = tk.Tk()
    app = PhishingAnalyzerApp(root)
    root.mainloop()
