import asyncio
import threading
import customtkinter as ctk
from tkinter import filedialog, messagebox

from src.utils.password_utils import PasswordUtils
from src.utils.task_coordinator import TaskContext
from src.views.base_view import BaseView


class FileEncryptionView(BaseView):

    def __init__(self, app: ctk.CTk, controller):
        super().__init__(app)
        self.controller = controller
        self.file_encrypt_task = TaskContext()
        self.file_decrypt_task = TaskContext()

    def show(self):
        self.app.clear_main_area()
        self.app._set_active_tab("file_enc")

        self.frame = ctk.CTkFrame(self.app.main_area, fg_color="transparent")
        self.frame.pack(fill="both", expand=True)

        self._create_page_header(
            self.frame, "File Encryption & Decryption",
            "Encrypt or decrypt files using authenticated ciphers and strong key derivation",
        )

        # Card 1: Input & Output
        files_card = self._create_card(self.frame, title="Input & Output")
        files_inner = ctk.CTkFrame(files_card, fg_color="transparent")
        files_inner.pack(fill="x", padx=16, pady=(4, 12))
        files_inner.columnconfigure(1, weight=1)

        ctk.CTkLabel(files_inner, text="Source file", font=self.app.FONT_BODY).grid(
            row=0, column=0, columnspan=3, padx=8, pady=(8, 0), sticky="w")
        self.file_input_entry = ctk.CTkEntry(
            files_inner, placeholder_text="Select file to encrypt or decrypt…",
            font=self.app.FONT_BODY,
        )
        self.file_input_entry.grid(row=1, column=0, columnspan=2, padx=(8, 4),
                                   pady=(2, 8), sticky="ew")
        ctk.CTkButton(
            files_inner, text="Browse", command=self.browse_input_file,
            width=90, fg_color=self.app.ACCENT, hover_color=self.app.ACCENT_HOVER,
        ).grid(row=1, column=2, padx=(4, 8), pady=(2, 8))

        ctk.CTkLabel(files_inner, text="Destination file", font=self.app.FONT_BODY).grid(
            row=2, column=0, columnspan=3, padx=8, pady=(4, 0), sticky="w")
        self.file_output_entry = ctk.CTkEntry(
            files_inner, placeholder_text="Choose where to save the result…",
            font=self.app.FONT_BODY,
        )
        self.file_output_entry.grid(row=3, column=0, columnspan=2, padx=(8, 4),
                                    pady=(2, 8), sticky="ew")
        ctk.CTkButton(
            files_inner, text="Browse", command=self.browse_output_file,
            width=90, fg_color=self.app.ACCENT, hover_color=self.app.ACCENT_HOVER,
        ).grid(row=3, column=2, padx=(4, 8), pady=(2, 8))

        # Card 2: Cài đặt mã hóa
        settings_card = self._create_card(self.frame, title="Encryption Settings")
        settings_inner = ctk.CTkFrame(settings_card, fg_color="transparent")
        settings_inner.pack(fill="x", padx=16, pady=(4, 12))
        settings_inner.columnconfigure(0, weight=1)
        settings_inner.columnconfigure(1, weight=1)

        # Mật khẩu 
        ctk.CTkLabel(settings_inner, text="Password", font=self.app.FONT_BODY).grid(
            row=0, column=0, columnspan=2, padx=8, pady=(8, 0), sticky="w")
        self.file_password_entry = ctk.CTkEntry(
            settings_inner, show="*",
            placeholder_text="Strong passphrase recommended",
            font=self.app.FONT_BODY,
        )
        self.file_password_entry.grid(row=1, column=0, columnspan=2,
                                      padx=8, pady=(2, 0), sticky="ew")
        ctk.CTkLabel(
            settings_inner,
            text="Use a memorable passphrase — 14+ chars recommended (10 min). Longer = fewer symbol requirements.",
            font=self.app.FONT_SMALL, text_color="gray60",
        ).grid(row=2, column=0, columnspan=2, padx=8, pady=(2, 8), sticky="w")

        # Thuật toán & KDF
        ctk.CTkLabel(settings_inner, text="Algorithm", font=self.app.FONT_BODY).grid(
            row=3, column=0, padx=8, pady=(4, 0), sticky="w")
        self.file_algorithm = ctk.CTkOptionMenu(
            settings_inner,
            values=["AES-256-GCM", "ChaCha20-Poly1305", "3DES", "Blowfish"],
        )
        self.file_algorithm.grid(row=4, column=0, padx=8, pady=(2, 8), sticky="ew")

        ctk.CTkLabel(settings_inner, text="Key Derivation", font=self.app.FONT_BODY).grid(
            row=3, column=1, padx=8, pady=(4, 0), sticky="w")
        self.file_kdf = ctk.CTkOptionMenu(
            settings_inner,
            values=["argon2", "pbkdf2"],
        )
        self.file_kdf.grid(row=4, column=1, padx=8, pady=(2, 8), sticky="ew")

        # Hành động
        _, btn_map = self._create_action_row(self.frame, [
            {"text": "Encrypt File", "command": self.encrypt_file, "width": 180},
            {"text": "Decrypt File", "command": self.decrypt_file, "width": 180,
             "fg_color": "#475569", "hover_color": "#64748b"},
            {"text": "Cancel", "command": self.cancel_file_operation,
             "width": 130, "state": "disabled",
             "fg_color": "#7f282e", "hover_color": "#991b1b"},
        ])
        self.btn_encrypt_file = btn_map["Encrypt File"]
        self.btn_decrypt_file = btn_map["Decrypt File"]
        self.btn_cancel_file = btn_map["Cancel"]

        # Card 3: Trạng thái và tiến trình
        status_card = self._create_card(self.frame)
        status_inner = ctk.CTkFrame(status_card, fg_color="transparent")
        status_inner.pack(fill="x", padx=16, pady=(8, 12))

        self.file_progress = ctk.CTkProgressBar(status_inner,
                                                 progress_color=self.app.ACCENT)
        self.file_progress.pack(fill="x", pady=(0, 6))
        self.file_progress.set(0)

        self.file_status_label = ctk.CTkLabel(
            status_inner, text="Select files and enter a password to begin",
            font=self.app.FONT_BODY, text_color="gray60",
        )
        self.file_status_label.pack(anchor="w")

        self.file_eta_label = ctk.CTkLabel(
            status_inner, text="", font=self.app.FONT_SMALL, text_color="gray60",
        )
        self.file_eta_label.pack(anchor="w", pady=(2, 0))

    def browse_input_file(self):
        """ Mở hộp thoại chọn file và điền đường dẫn vào trường input. """
        filename = filedialog.askopenfilename()
        if filename:
            self.file_input_entry.delete(0, 'end')
            self.file_input_entry.insert(0, filename)

    def browse_output_file(self):
        """ Mở hộp thoại chọn file và điền đường dẫn vào trường output. """
        filename = filedialog.asksaveasfilename()
        if filename:
            self.file_output_entry.delete(0, 'end')
            self.file_output_entry.insert(0, filename)

    def encrypt_file(self):
        """ Mã hóa file đã chọn với các thiết lập đã nhập. 
            Chạy trong luồng riêng để tránh treo UI, và sử dụng TaskContext để ngăn chạy trùng lặp. 
            Cập nhật tiến trình và trạng thái trong UI, và cho phép hủy tác vụ đang chạy. """
        # Kiểm tra có tác vụ nào đang chạy không
        if not self.file_encrypt_task.start():
            messagebox.showwarning("Busy", "File encryption is already in progress")
            return

        input_path = self.file_input_entry.get()
        output_path = self.file_output_entry.get()
        password = self.file_password_entry.get()
        algorithm = self.file_algorithm.get()
        kdf = self.file_kdf.get()

        if not input_path or not output_path or not password:
            self.file_encrypt_task.finish()
            messagebox.showerror("Error", "Please fill all fields")
            return

        valid, msg = PasswordUtils.validate_password_complexity(password)
        if not valid:
            self.file_encrypt_task.finish()
            messagebox.showerror("Error", msg)
            return

        # Không cho phép thao tác khác trong khi đang chạy
        self.app.after(0, lambda: self.btn_encrypt_file.configure(state="disabled"))
        self.app.after(0, lambda: self.btn_decrypt_file.configure(state="disabled"))
        self.app.after(0, lambda: self.btn_cancel_file.configure(state="normal"))

        def progress_callback(progress, eta):
            """ Cập nhật tiến độ và ETA trong UI. Được gọi từ luồng phụ, 
                nên sử dụng after() để đảm bảo an toàn với luồng chính. """
            # Sử dụng after() để cập nhật UI từ luồng chính
            self.app.after(0, lambda: self.file_progress.set(progress / 100))
            self.app.after(0, lambda: self.file_status_label.configure(text=f"Encrypting... {progress}%"))
            self.app.after(0, lambda: self.file_eta_label.configure(text=f"ETA: {eta}"))

        def run_async():
            """ Chạy mã hóa trong luồng riêng để tránh treo UI. 
                Sử dụng TaskContext để ngăn chạy trùng lặp, và cập nhật UI khi hoàn thành hoặc nếu có lỗi. 
                Cho phép hủy tác vụ đang chạy. """
            try:
                loop = asyncio.new_event_loop()
                asyncio.set_event_loop(loop)
                success, message = loop.run_until_complete(
                    self.controller.encrypt_file_async(
                        input_path, output_path, password, algorithm, progress_callback, kdf, self.file_encrypt_task.token
                    )
                )
                loop.close()

                if success:
                    self.app.after(0, lambda: self.file_status_label.configure(text="Encryption Complete!"))
                    self.app.after(0, lambda: messagebox.showinfo("Success", message))
                elif self.file_encrypt_task.is_cancelled():
                    self.app.after(0, lambda: self.file_status_label.configure(text="Encryption Cancelled"))
                    self.app.after(0, lambda: self.file_progress.set(0))
                else:
                    self.app.after(0, lambda: self.file_status_label.configure(text="Encryption Failed"))
                    self.app.after(0, lambda: messagebox.showerror("Error", message))
            except Exception as exc:
                err = str(exc) or type(exc).__name__
                self.app.after(0, lambda: self.file_status_label.configure(text="Encryption Failed"))
                self.app.after(0, lambda: messagebox.showerror("Error", f"Encryption failed: {err}"))
            finally:
                # Cho phép thao tác khác và đánh dấu tác vụ đã hoàn thành
                self.app.after(0, lambda: self.btn_encrypt_file.configure(state="normal"))
                self.app.after(0, lambda: self.btn_decrypt_file.configure(state="normal"))
                self.app.after(0, lambda: self.btn_cancel_file.configure(state="disabled"))
                self.file_encrypt_task.finish()

        thread = threading.Thread(target=run_async, daemon=True)
        thread.start()

    def cancel_file_operation(self):
        """Hủy tác vụ file đang chạy."""
        if self.file_encrypt_task.is_running():
            self.file_encrypt_task.cancel()
            self.file_status_label.configure(text="Cancelling encryption...")
        elif self.file_decrypt_task.is_running():
            self.file_decrypt_task.cancel()
            self.file_status_label.configure(text="Cancelling decryption...")

    def decrypt_file(self):
        """ Giải mã file đã chọn với các thiết lập đã nhập."""
        # Kiểm tra có tác vụ nào đang chạy không
        if not self.file_decrypt_task.start():
            messagebox.showwarning("Busy", "File decryption is already in progress")
            return

        input_path = self.file_input_entry.get()
        output_path = self.file_output_entry.get()
        password = self.file_password_entry.get()
        kdf = self.file_kdf.get()

        if not input_path or not output_path or not password:
            self.file_decrypt_task.finish()
            messagebox.showerror("Error", "Please fill all fields")
            return

        # Không cho phép thao tác khác trong khi đang chạy
        self.app.after(0, lambda: self.btn_encrypt_file.configure(state="disabled"))
        self.app.after(0, lambda: self.btn_decrypt_file.configure(state="disabled"))
        self.app.after(0, lambda: self.btn_cancel_file.configure(state="normal"))

        def progress_callback(progress, eta):
            """ Cập nhật tiến độ và ETA trong UI. Được gọi từ luồng phụ,
                nên sử dụng after() để đảm bảo an toàn với luồng chính. """
            # Dùng after() để cập nhật UI từ luồng chính
            self.app.after(0, lambda: self.file_progress.set(progress / 100))
            self.app.after(0, lambda: self.file_status_label.configure(text=f"Decrypting... {progress}%"))
            self.app.after(0, lambda: self.file_eta_label.configure(text=f"ETA: {eta}"))

        def run_async():
            """ Chạy giải mã trong luồng riêng để tránh treo UI.
                Sử dụng TaskContext để ngăn chạy trùng lặp, và cập nhật UI khi hoàn thành hoặc nếu có lỗi.
                Cho phép hủy tác vụ đang chạy. """
            try:
                loop = asyncio.new_event_loop()
                asyncio.set_event_loop(loop)
                success, message = loop.run_until_complete(
                    self.controller.decrypt_file_async(
                        input_path, output_path, password, progress_callback, kdf, self.file_decrypt_task.token
                    )
                )
                loop.close()

                if success:
                    self.app.after(0, lambda: self.file_status_label.configure(text="Decryption Complete!"))
                    self.app.after(0, lambda: messagebox.showinfo("Success", message))
                elif self.file_decrypt_task.is_cancelled():
                    self.app.after(0, lambda: self.file_status_label.configure(text="Decryption Cancelled"))
                    self.app.after(0, lambda: self.file_progress.set(0))
                else:
                    self.app.after(0, lambda: self.file_status_label.configure(text="Decryption Failed"))
                    self.app.after(0, lambda: messagebox.showerror("Error", message))
            except Exception as exc:
                err = str(exc) or type(exc).__name__
                self.app.after(0, lambda: self.file_status_label.configure(text="Decryption Failed"))
                self.app.after(0, lambda: messagebox.showerror("Error", f"Decryption failed: {err}"))
            finally:
                # Re-enable buttons and mark task as finished
                self.app.after(0, lambda: self.btn_encrypt_file.configure(state="normal"))
                self.app.after(0, lambda: self.btn_decrypt_file.configure(state="normal"))
                self.app.after(0, lambda: self.btn_cancel_file.configure(state="disabled"))
                self.file_decrypt_task.finish()

        thread = threading.Thread(target=run_async, daemon=True)
        thread.start()
