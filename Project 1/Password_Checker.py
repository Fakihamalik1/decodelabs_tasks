import tkinter as tk
from tkinter import font as tkfont
import re
import secrets
import string

# ── Step 1: Colors & fonts ─────────────────────
BG          = "#0b1120"   # page background
CARD_BG     = "#141c30"   # card background
CARD_BORDER = "#1f2a44"
ENTRY_BG    = "#0e1626"
TEXT_MAIN   = "#f5f7fa"
TEXT_SUB    = "#8b93a7"
ACCENT_BLUE = "#3b82f6"
RED         = "#ef4444"
ORANGE      = "#f59e0b"
BLUE_L      = "#60a5fa"
BLUE_D      = "#2563eb"
GREEN       = "#22c55e"
BAR_OFF     = "#232c42"

FONT_TITLE   = ("Segoe UI", 15, "bold")
FONT_CARD_H  = ("Segoe UI", 13, "bold")
FONT_SUB     = ("Segoe UI", 9)
FONT_ENTRY   = ("Segoe UI", 14)
FONT_LABEL   = ("Segoe UI", 10)
FONT_BADGE   = ("Segoe UI", 9, "bold")
FONT_CHECK   = ("Segoe UI", 10)

# ── Step 2: Common / "leaked" password blocklist ───────────────
COMMON_PASSWORDS = {
    "123456", "password", "123456789", "12345678", "12345", "qwerty",
    "abc123", "password1", "111111", "123123", "letmein", "iloveyou",
    "admin", "welcome", "monkey", "dragon", "football", "1234567",
    "1234567890", "qwerty123", "000000", "zaq1zaq1", "sunshine",
    "princess", "login", "passw0rd", "starwars", "pakistan123",
}

SYMBOLS = set("!@#$%^&*()-_=+[]{};:'\",.<>/?\\|`~")


# ── Step 3: Scoring logic (pure string handling / condition checks) ────
def analyze_password(pwd: str) -> dict:
    length_ok   = len(pwd) >= 8
    has_digit   = any(c.isdigit() for c in pwd)
    has_symbol  = any(c in SYMBOLS for c in pwd)
    has_upper   = any(c.isupper() for c in pwd)
    has_lower   = any(c.islower() for c in pwd)
    is_common   = pwd.lower() in COMMON_PASSWORDS
    has_pattern = bool(re.search(r'(.)\1{2,}', pwd)) or bool(
        re.search(r'(0123|1234|2345|3456|4567|5678|6789|abcd|qwerty)', pwd.lower())
    )

    # score out of 6 — variety points feed the 4-segment bar
    score = sum([length_ok, has_digit, has_symbol, has_upper, has_lower, len(pwd) >= 12])
    if is_common:
        score = 0  # blocklisted password is always Weak, no matter what

    if not pwd:
        level = "Empty"
    elif is_common or score <= 2:
        level = "Weak"
    elif score <= 4:
        level = "Medium"
    else:
        level = "Strong"

    return {
        "length_ok": length_ok, "has_digit": has_digit, "has_symbol": has_symbol,
        "has_upper": has_upper, "is_common": is_common, "has_pattern": has_pattern,
        "score": score, "level": level,
    }


def suggest_password(length: int = 14) -> str:
    """Cryptographically secure suggestion (bonus)."""
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*-_"
    while True:
        pwd = "".join(secrets.choice(alphabet) for _ in range(length))
        r = analyze_password(pwd)
        if r["level"] == "Strong" and not r["is_common"]:
            return pwd


# ── Step 4: Rounded-rectangle helper (canvas has no native rounded Frame) ─
def round_rect(canvas, x1, y1, x2, y2, r=18, **kw):
    pts = [x1+r,y1, x2-r,y1, x2,y1, x2,y1+r, x2,y2-r, x2,y2, x2-r,y2,
           x1+r,y2, x1,y2, x1,y2-r, x1,y1+r, x1,y1]
    return canvas.create_polygon(pts, smooth=True, **kw)


# ── Step 5: Main App ────────────────────────────────────────────────────
class PasswordCheckerApp:
    def __init__(self, root):
        self.root = root
        root.title("Password Strength Checker")
        root.configure(bg=BG)
        root.geometry("480x620")
        root.resizable(False, False)

        self.show_pwd = tk.BooleanVar(value=False)

        tk.Label(root, text="Password Strength Checker",
                 bg=BG, fg=TEXT_MAIN, font=FONT_TITLE).pack(pady=(28, 18))

        # Card canvas
        self.canvas = tk.Canvas(root, width=420, height=520, bg=BG, highlightthickness=0)
        self.canvas.pack()
        round_rect(self.canvas, 4, 4, 416, 516, r=22, fill=CARD_BG, outline=CARD_BORDER, width=1)

        pad = 30

        # -- Card header --
        self.canvas.create_text(pad, 40, anchor="w", text="Create a Password",
                                 fill=TEXT_MAIN, font=FONT_CARD_H)
        self.canvas.create_text(pad, 66, anchor="w",
                                 text="Choose a strong password to keep your account secure.",
                                 fill=TEXT_SUB, font=FONT_SUB)

        # -- Entry field row --
        entry_y = 100
        round_rect(self.canvas, pad, entry_y, 390, entry_y+46, r=12,
                   fill=ENTRY_BG, outline=CARD_BORDER, width=1)

        self.entry = tk.Entry(root, font=FONT_ENTRY, show="•", bd=0,
                               bg=ENTRY_BG, fg=TEXT_MAIN, insertbackground=TEXT_MAIN,
                               relief="flat")
        self.entry.bind("<KeyRelease>", self.on_key)
        self.canvas.create_window(pad+12, entry_y+23, anchor="w", window=self.entry, width=250)

        # eye toggle
        self.eye_btn = tk.Label(root, text="👁", bg=ENTRY_BG, fg=TEXT_SUB,
                                 font=("Segoe UI", 12), cursor="hand2")
        self.eye_btn.bind("<Button-1>", self.toggle_visibility)
        self.canvas.create_window(300, entry_y+23, window=self.eye_btn)

        # submit/suggest tick (no circle background)
        self.check_btn = tk.Label(root, text="✓", bg=CARD_BG, fg=TEXT_MAIN,
                                   font=("Arial", 14, "bold"), cursor="hand2")
        self.check_btn.bind("<Button-1>", lambda e: self.fill_suggestion())
        self.canvas.create_window(340, entry_y+23, window=self.check_btn)

        # -- Strength row --
        strength_y = 180
        self.canvas.create_text(pad, strength_y, anchor="w", text="Password Strength",
                                 fill=TEXT_MAIN, font=FONT_LABEL)
        self.badge_dot = self.canvas.create_oval(300, strength_y-5, 310, strength_y+5,
                                                   fill=TEXT_SUB, outline="")
        self.badge_text = self.canvas.create_text(318, strength_y, anchor="w", text="—",
                                                    fill=TEXT_SUB, font=FONT_BADGE)

        # -- Segmented strength bar --
        bar_y = 205
        self.segments = []
        seg_w, gap = 78, 6
        for i in range(4):
            x = pad + i * (seg_w + gap)
            seg = self.canvas.create_rectangle(x, bar_y, x+seg_w, bar_y+8,
                                                fill=BAR_OFF, outline="")
            self.segments.append(seg)

        # -- Checklist --
        self.check_items = {}
        labels = [
            ("length_ok", "At least 8 characters"),
            ("has_digit", "Includes a number"),
            ("has_symbol", "Includes a symbol"),
            ("has_upper", "Includes an uppercase letter"),
            ("not_common", "Not a common / leaked password"),
        ]
        cy = 250
        for key, text in labels:
            circle = self.canvas.create_oval(pad, cy, pad+18, cy+18,
                                              fill=ENTRY_BG, outline=CARD_BORDER)
            mark = self.canvas.create_text(pad+9, cy+9, text="✓", fill=TEXT_SUB,
                                            font=("Segoe UI", 9, "bold"))
            label = self.canvas.create_text(pad+30, cy+9, anchor="w", text=text,
                                             fill=TEXT_SUB, font=FONT_CHECK)
            self.check_items[key] = (circle, mark, label)
            cy += 34

        # -- Feedback line --
        self.feedback = self.canvas.create_text(pad, cy+14, anchor="w", text="",
                                                  fill=TEXT_SUB, font=("Segoe UI", 9),
                                                  width=360)

        # -- Suggest button (bonus) --
        suggest_btn = tk.Button(root, text="Suggest a strong password", bd=0,
                                 bg=BLUE_D, fg="white", activebackground=ACCENT_BLUE,
                                 activeforeground="white", font=("Segoe UI", 9, "bold"),
                                 cursor="hand2", command=self.fill_suggestion)
        self.canvas.create_window(210, cy+55, window=suggest_btn, width=220, height=32)

        self.on_key()  # initial render

    # ── Step 6: Event handlers ─────────────────────────────────────────
    def toggle_visibility(self, event=None):
        self.show_pwd.set(not self.show_pwd.get())
        self.entry.config(show="" if self.show_pwd.get() else "•")
        self.eye_btn.config(text="⊘" if self.show_pwd.get() else "👁")

    def fill_suggestion(self):
        pwd = suggest_password()
        self.entry.delete(0, tk.END)
        self.entry.insert(0, pwd)
        self.on_key()

    def on_key(self, event=None):
        pwd = self.entry.get()
        r = analyze_password(pwd)

        # -- badge --
        level_colors = {"Empty": TEXT_SUB, "Weak": RED, "Medium": ORANGE, "Strong": GREEN}
        color = level_colors[r["level"]]
        self.canvas.itemconfig(self.badge_dot, fill=color)
        self.canvas.itemconfig(self.badge_text, text=r["level"], fill=color)

        # -- segmented bar: fill count depends on score (0-6 -> 0-4 segments) --
        filled = 0 if r["level"] == "Empty" else max(1, min(4, round(r["score"] / 6 * 4)))
        seg_colors = [RED, ORANGE, BLUE_L, BLUE_D]
        for i, seg in enumerate(self.segments):
            self.canvas.itemconfig(seg, fill=seg_colors[i] if i < filled else BAR_OFF)

        # -- checklist --
        states = {
            "length_ok": r["length_ok"],
            "has_digit": r["has_digit"],
            "has_symbol": r["has_symbol"],
            "has_upper": r["has_upper"],
            "not_common": not r["is_common"] and bool(pwd),
        }
        for key, ok in states.items():
            circle, mark, label = self.check_items[key]
            c = GREEN if ok else CARD_BORDER
            self.canvas.itemconfig(circle, outline=c, fill=ENTRY_BG)
            self.canvas.itemconfig(mark, fill=GREEN if ok else TEXT_SUB)
            self.canvas.itemconfig(label, fill=TEXT_MAIN if ok else TEXT_SUB)

        # -- feedback text (bonus: pattern / leaked warning) --
        if not pwd:
            fb = ""
        elif r["is_common"]:
            fb = "⚠ This password appears in common leak lists — pick another."
        elif r["has_pattern"]:
            fb = "⚠ Avoid repeated or sequential characters (e.g. 1234, aaa)."
        elif r["level"] == "Strong":
            fb = "✓ Great job — this password is strong."
        else:
            fb = "Tip: mix upper/lowercase, numbers and symbols for a higher score."
        self.canvas.itemconfig(self.feedback, text=fb)


if __name__ == "__main__":
    root = tk.Tk()
    app = PasswordCheckerApp(root)
    root.mainloop()
