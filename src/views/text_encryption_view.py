import customtkinter as ctk
import matplotlib.pyplot as plt
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
import pyperclip
from tkinter import messagebox

from src.views.base_view import BaseView


class TextEncryptionView(BaseView):

    def __init__(self, app: ctk.CTk, controller):
        super().__init__(app)
        self.controller = controller

    def show(self):
        self.app.clear_main_area()
        self.app._set_active_tab("text_enc")

        self.frame = ctk.CTkFrame(self.app.main_area, fg_color="transparent")
        self.frame.pack(fill="both", expand=True)

        self._create_page_header(self.frame, "Text Encryption & Decryption",
                                  "Encrypt, decrypt and benchmark text ciphers")

        # -- Thẻ 1: Vùng nhập nội dung ------------------------------------------
        input_card = self._create_card(self.frame, title="Input")
        self.text_input = ctk.CTkTextbox(input_card, height=100,
                                          font=self.app.FONT_BODY)
        self.text_input.pack(fill="x", padx=14, pady=(4, 12))

        # -- Thẻ 2: Thiết lập mã hóa văn bản ------------------------------------
        settings_card = self._create_card(self.frame, title="Encryption Settings")
        s_inner = ctk.CTkFrame(settings_card, fg_color="transparent")
        s_inner.pack(fill="x", padx=16, pady=(4, 12))
        s_inner.columnconfigure(0, weight=1)
        s_inner.columnconfigure(1, weight=1)

        # Mật khẩu chiếm toàn bộ chiều ngang
        ctk.CTkLabel(s_inner, text="Password", font=self.app.FONT_BODY).grid(
            row=0, column=0, columnspan=2, padx=8, pady=(8, 0), sticky="w")
        self.text_password_entry = ctk.CTkEntry(
            s_inner, show="*",
            placeholder_text="Required for modern ciphers",
            font=self.app.FONT_BODY,
        )
        self.text_password_entry.grid(row=1, column=0, columnspan=2,
                                       padx=8, pady=(2, 8), sticky="ew")

        # Thuật toán và kiểu mã hóa đầu ra đặt cạnh nhau
        ctk.CTkLabel(s_inner, text="Algorithm", font=self.app.FONT_BODY).grid(
            row=2, column=0, padx=8, pady=(4, 0), sticky="w")
        self.text_algorithm = ctk.CTkOptionMenu(
            s_inner,
            values=["AES-GCM", "3DES", "Blowfish", "ChaCha20-Poly1305", "Caesar", "Vigenere"],
        )
        self.text_algorithm.grid(row=3, column=0, padx=8, pady=(2, 8), sticky="ew")

        ctk.CTkLabel(s_inner, text="Encoding", font=self.app.FONT_BODY).grid(
            row=2, column=1, padx=8, pady=(4, 0), sticky="w")
        self.text_encoding = ctk.CTkOptionMenu(
            s_inner,
            values=["base64", "hex", "raw"],
        )
        self.text_encoding.grid(row=3, column=1, padx=8, pady=(2, 8), sticky="ew")

        # -- Nhóm nút thao tác --------------------------------------------------
        self._create_action_row(self.frame, [
            {"text": "Encrypt", "command": self.encrypt_text, "width": 140},
            {"text": "Decrypt", "command": self.decrypt_text, "width": 140,
             "fg_color": "#475569", "hover_color": "#64748b"},
            {"text": "Benchmark All", "command": self.benchmark_algorithms,
             "width": 160, "fg_color": "#475569", "hover_color": "#64748b"},
        ])

        # -- Thẻ 3: Kết quả đầu ra ----------------------------------------------
        output_card = self._create_card(self.frame, title="Output")
        self.text_output = ctk.CTkTextbox(output_card, height=100,
                                           font=self.app.FONT_MONO)
        self.text_output.pack(fill="x", padx=14, pady=(4, 6))

        ctk.CTkButton(
            output_card, text="Copy to Clipboard",
            command=self.copy_to_clipboard, width=150,
            fg_color=self.app.ACCENT, hover_color=self.app.ACCENT_HOVER,
        ).pack(anchor="e", padx=14, pady=(0, 10))

    def encrypt_text(self):
        text = self.text_input.get("1.0", "end-1c")
        password = self.text_password_entry.get()
        algorithm = self.text_algorithm.get()
        encoding = self.text_encoding.get()

        if not text:
            messagebox.showerror("Error", "Please enter text to encrypt")
            return

        if algorithm not in ['Caesar', 'Vigenere'] and not password:
            messagebox.showerror("Error", "Please enter a password")
            return

        success, result, benchmark = self.controller.encrypt_text(
            text, password, algorithm, encoding
        )

        if success:
            self.text_output.delete("1.0", "end")
            self.text_output.insert("1.0", result)
            if benchmark:
                bench_text = f"\n\nBenchmark:\nTime: {benchmark['time_ms']} ms\nExpansion: {benchmark['expansion_ratio']}x"
                self.text_output.insert("end", bench_text)
        else:
            messagebox.showerror("Error", result)

    def decrypt_text(self):
        text = self.text_input.get("1.0", "end-1c")
        password = self.text_password_entry.get()
        algorithm = self.text_algorithm.get()
        encoding = self.text_encoding.get()

        if not text:
            messagebox.showerror("Error", "Please enter text to decrypt")
            return

        success, result = self.controller.decrypt_text(text, password, algorithm, encoding)

        if success:
            self.text_output.delete("1.0", "end")
            self.text_output.insert("1.0", result)
        else:
            messagebox.showerror("Error", result)

    def benchmark_algorithms(self):
        text = self.text_input.get("1.0", "end-1c")
        password = self.text_password_entry.get()

        if not text or not password:
            messagebox.showerror("Error", "Please enter text and password")
            return

        algorithms = ["AES-GCM", "3DES", "Blowfish", "ChaCha20-Poly1305"]
        results = self.controller.benchmark_algorithms(text, password, algorithms)

        window = ctk.CTkToplevel(self.app)
        window.title("Benchmark Results")
        window.geometry("800x600")

        fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10, 4))

        algos = list(results.keys())
        times = [results[a]['time_ms'] for a in algos]
        expansions = [results[a]['expansion_ratio'] for a in algos]

        ax1.bar(algos, times, color='skyblue')
        ax1.set_ylabel('Time (ms)')
        ax1.set_title('Encryption Speed')
        ax1.tick_params(axis='x', rotation=45)

        ax2.bar(algos, expansions, color='lightcoral')
        ax2.set_ylabel('Expansion Ratio')
        ax2.set_title('Ciphertext Expansion')
        ax2.tick_params(axis='x', rotation=45)

        plt.tight_layout()

        canvas = FigureCanvasTkAgg(fig, master=window)
        canvas.draw()
        canvas.get_tk_widget().pack(fill="both", expand=True)

    def copy_to_clipboard(self):
        text = self.text_output.get("1.0", "end-1c")
        if text:
            pyperclip.copy(text)
            messagebox.showinfo("Success", "Copied to clipboard!")
