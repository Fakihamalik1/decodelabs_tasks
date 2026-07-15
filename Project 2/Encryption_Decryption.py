import tkinter as tk

# ── Step 1: Shared color palette ────────────
BG          = "#0b1120"
CARD_BG     = "#141c30"
CARD_BORDER = "#1f2a44"
ENTRY_BG    = "#0e1626"
TEXT_MAIN   = "#f5f7fa"
TEXT_SUB    = "#8b93a7"
ACCENT_BLUE = "#3b82f6"
BLUE_D      = "#2563eb"
GREEN       = "#22c55e"
RED         = "#ef4444"

FONT_TITLE  = ("Segoe UI", 15, "bold")
FONT_CARD_H = ("Segoe UI", 13, "bold")
FONT_SUB    = ("Segoe UI", 9)
FONT_LABEL  = ("Segoe UI", 10)
FONT_MONO   = ("Consolas", 11)
FONT_BTN    = ("Segoe UI", 10, "bold")


# ── Step 2: Rounded-rectangle helper ────────────────────────────────────
def round_rect(canvas, x1, y1, x2, y2, r=18, **kw):
    pts = [x1+r,y1, x2-r,y1, x2,y1, x2,y1+r, x2,y2-r, x2,y2, x2-r,y2,
           x1+r,y2, x1,y2, x1,y2-r, x1,y1+r, x1,y1]
    return canvas.create_polygon(pts, smooth=True, **kw)


# ── Step 3: Caesar cipher logic (ord/chr + modulo, per the spec) ───────
def caesar_shift(text: str, key: int, encrypt: bool = True) -> str:
    n = key if encrypt else -key
    result = []
    for ch in text:
        if ch.isupper():
            result.append(chr((ord(ch) - 65 + n) % 26 + 65))
        elif ch.islower():
            result.append(chr((ord(ch) - 97 + n) % 26 + 97))
        else:
            result.append(ch)  # spaces/punctuation untouched (edge case)
    return "".join(result)


# ── Step 4: Vigenère cipher logic (bonus — multi-letter key) ───────────
def vigenere_shift(text: str, keyword: str, encrypt: bool = True) -> str:
    keyword = "".join(c for c in keyword if c.isalpha()) or "A"
    result = []
    k_index = 0
    for ch in text:
        if ch.isalpha():
            k_char = keyword[k_index % len(keyword)].upper()
            n = ord(k_char) - 65
            n = n if encrypt else -n
            if ch.isupper():
                result.append(chr((ord(ch) - 65 + n) % 26 + 65))
            else:
                result.append(chr((ord(ch) - 97 + n) % 26 + 97))
            k_index += 1
        else:
            result.append(ch)  # spaces/punctuation don't consume keyword position
    return "".join(result)


# ── Step 5: Main App ────────────────────────────────────────────────────
class CipherApp:
    def __init__(self, root):
        self.root = root
        root.title("Encryption & Decryption")
        root.configure(bg=BG)
        root.geometry("520x680")
        root.resizable(False, False)

        self.mode = tk.StringVar(value="caesar")  # "caesar" | "vigenere"

        tk.Label(root, text="Encryption & Decryption",
                 bg=BG, fg=TEXT_MAIN, font=FONT_TITLE).pack(pady=(24, 14))

        # ── Card ──
        self.canvas = tk.Canvas(root, width=460, height=600, bg=BG, highlightthickness=0)
        self.canvas.pack()
        round_rect(self.canvas, 4, 4, 456, 596, r=22, fill=CARD_BG, outline=CARD_BORDER, width=1)

        pad = 30
        y = 36
        self.canvas.create_text(pad, y, anchor="w", text="Encrypt / Decrypt Text",
                                 fill=TEXT_MAIN, font=FONT_CARD_H)
        y += 24
        self.canvas.create_text(pad, y, anchor="w",
                                 text="Caesar or Vigenère cipher — same key locks and unlocks.",
                                 fill=TEXT_SUB, font=FONT_SUB)

        # -- Mode selector --
        y += 30
        self.canvas.create_text(pad, y, anchor="w", text="Cipher Mode", fill=TEXT_MAIN, font=FONT_LABEL)
        y += 24
        mode_frame = tk.Frame(root, bg=CARD_BG)
        self.canvas.create_window(pad, y, anchor="w", window=mode_frame)
        for val, text in [("caesar", "Caesar (shift key)"), ("vigenere", "Vigenère (keyword)")]:
            tk.Radiobutton(mode_frame, text=text, variable=self.mode, value=val,
                            bg=CARD_BG, fg=TEXT_MAIN, selectcolor=ENTRY_BG,
                            activebackground=CARD_BG, activeforeground=TEXT_MAIN,
                            font=FONT_SUB, command=self.toggle_mode).pack(side="left", padx=(0, 16))

        # -- Key input row (shift number OR keyword text, swapped by toggle_mode) --
        y += 40
        self.key_label = self.canvas.create_text(pad, y, anchor="w", text="Shift Key (1-25)",
                                                   fill=TEXT_MAIN, font=FONT_LABEL)
        y += 24
        round_rect(self.canvas, pad, y, 200, y+34, r=10, fill=ENTRY_BG, outline=CARD_BORDER)
        self.key_entry = tk.Entry(root, font=FONT_MONO, bd=0, bg=ENTRY_BG, fg=TEXT_MAIN,
                                   insertbackground=TEXT_MAIN, relief="flat")
        self.key_entry.insert(0, "3")
        self.canvas.create_window(pad+10, y+17, anchor="w", window=self.key_entry, width=155)

        # -- Plaintext input --
        y += 55
        self.canvas.create_text(pad, y, anchor="w", text="Plaintext", fill=TEXT_MAIN, font=FONT_LABEL)
        y += 22
        round_rect(self.canvas, pad, y, 430, y+70, r=10, fill=ENTRY_BG, outline=CARD_BORDER)
        self.plain_text = tk.Text(root, font=FONT_MONO, bd=0, bg=ENTRY_BG, fg=TEXT_MAIN,
                                   insertbackground=TEXT_MAIN, relief="flat", height=3, width=44,
                                   wrap="word")
        self.canvas.create_window(pad+8, y+8, anchor="nw", window=self.plain_text)

        # -- Buttons --
        y += 85
        enc_btn = tk.Button(root, text="Encrypt →", bd=0, bg=ACCENT_BLUE, fg="white",
                             activebackground=BLUE_D, activeforeground="white", font=FONT_BTN,
                             cursor="hand2", command=self.do_encrypt)
        self.canvas.create_window(pad+80, y, window=enc_btn, width=150, height=34)

        dec_btn = tk.Button(root, text="Decrypt →", bd=0, bg=CARD_BG, fg=TEXT_MAIN,
                             activebackground=ENTRY_BG, activeforeground=TEXT_MAIN, font=FONT_BTN,
                             highlightbackground=CARD_BORDER, highlightthickness=1,
                             cursor="hand2", command=self.do_decrypt)
        self.canvas.create_window(pad+240, y, window=dec_btn, width=150, height=34)

        # -- Encrypted output --
        y += 40
        self.canvas.create_text(pad, y, anchor="w", text="Encrypted Output",
                                 fill=TEXT_MAIN, font=FONT_LABEL)
        y += 22
        round_rect(self.canvas, pad, y, 430, y+55, r=10, fill=ENTRY_BG, outline=CARD_BORDER)
        self.enc_text = tk.Text(root, font=FONT_MONO, bd=0, bg=ENTRY_BG, fg=GREEN,
                                 insertbackground=TEXT_MAIN, relief="flat", height=2, width=44,
                                 wrap="word", state="disabled")
        self.canvas.create_window(pad+8, y+8, anchor="nw", window=self.enc_text)

        # -- Decrypted output --
        y += 70
        self.canvas.create_text(pad, y, anchor="w", text="Decrypted Output",
                                 fill=TEXT_MAIN, font=FONT_LABEL)
        y += 22
        round_rect(self.canvas, pad, y, 430, y+55, r=10, fill=ENTRY_BG, outline=CARD_BORDER)
        self.dec_text = tk.Text(root, font=FONT_MONO, bd=0, bg=ENTRY_BG, fg=ACCENT_BLUE,
                                 insertbackground=TEXT_MAIN, relief="flat", height=2, width=44,
                                 wrap="word", state="disabled")
        self.canvas.create_window(pad+8, y+8, anchor="nw", window=self.dec_text)

        # -- Status / feedback line --
        y += 68
        self.status = self.canvas.create_text(pad, y, anchor="w", text="",
                                                fill=TEXT_SUB, font=FONT_SUB, width=400)

        self.toggle_mode()

    # ── Step 6: Mode toggle ────────────────────────────────────────────
    def toggle_mode(self):
        if self.mode.get() == "caesar":
            self.canvas.itemconfig(self.key_label, text="Shift Key (1-25)")
            self.key_entry.delete(0, tk.END)
            self.key_entry.insert(0, "3")
        else:
            self.canvas.itemconfig(self.key_label, text="Keyword (letters only)")
            self.key_entry.delete(0, tk.END)
            self.key_entry.insert(0, "DECODE")

    # ── Step 7: Encrypt / Decrypt handlers ─────────────────────────────
    def _set_text(self, widget, value, color=None):
        widget.config(state="normal")
        widget.delete("1.0", tk.END)
        widget.insert("1.0", value)
        if color:
            widget.config(fg=color)
        widget.config(state="disabled")

    def do_encrypt(self):
        plaintext = self.plain_text.get("1.0", "end-1c")
        if not plaintext:
            self._set_status("Type some plaintext first.", RED)
            return
        try:
            cipher = self._run_cipher(plaintext, encrypt=True)
        except ValueError as e:
            self._set_status(str(e), RED)
            return
        self._set_text(self.enc_text, cipher, GREEN)
        self._set_text(self.dec_text, "", TEXT_SUB)
        self._set_status("✓ Encrypted successfully.", GREEN)

    def do_decrypt(self):
        ciphertext = self.enc_text.get("1.0", "end-1c")
        if not ciphertext:
            self._set_status("Nothing to decrypt yet — encrypt first.", RED)
            return
        try:
            plain = self._run_cipher(ciphertext, encrypt=False)
        except ValueError as e:
            self._set_status(str(e), RED)
            return
        self._set_text(self.dec_text, plain, ACCENT_BLUE)
        original = self.plain_text.get("1.0", "end-1c")
        if plain == original:
            self._set_status("✓ Decrypted — matches original plaintext.", GREEN)
        else:
            self._set_status("✓ Decrypted.", TEXT_SUB)

    def _run_cipher(self, text, encrypt):
        if self.mode.get() == "caesar":
            key_raw = self.key_entry.get().strip()
            if not key_raw.lstrip("-").isdigit():
                raise ValueError("Shift key must be a number (1-25).")
            key = int(key_raw) % 26
            return caesar_shift(text, key, encrypt)
        else:
            keyword = self.key_entry.get().strip()
            if not any(c.isalpha() for c in keyword):
                raise ValueError("Keyword must contain letters.")
            return vigenere_shift(text, keyword, encrypt)

    def _set_status(self, msg, color):
        self.canvas.itemconfig(self.status, text=msg, fill=color)


if __name__ == "__main__":
    root = tk.Tk()
    app = CipherApp(root)
    root.mainloop()
