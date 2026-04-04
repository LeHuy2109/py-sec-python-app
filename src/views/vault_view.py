import os
import customtkinter as ctk
import pyperclip
import qrcode
from PIL import Image, ImageTk
from tkinter import messagebox

from src.models.password_vault_model import PasswordVaultModel
from src.utils.password_utils import PasswordUtils
from src.views.base_view import BaseView


class VaultView(BaseView):

    def __init__(self, app: ctk.CTk, vault_model: PasswordVaultModel):
        super().__init__(app)
        self.vault_model = vault_model
        self.vault_unlocked = False
        self.totp_secret = None
        self._generator_history: list[str] = []
        self._clipboard_clear_jobs: list[str] = []

    def show(self):
        self.app.clear_main_area()
        self.app._set_active_tab("vault")

        self.frame = ctk.CTkFrame(self.app.main_area, fg_color="transparent")
        self.frame.pack(fill="both", expand=True)

        self._create_page_header(self.frame, "Password Vault",
                                  "Zero-knowledge encrypted vault with 2FA")

        if not self.vault_unlocked:
            self.show_vault_unlock_screen(self.frame)
        else:
            self.show_vault_main_screen(self.frame)

    def show_vault_unlock_screen(self, parent):
        vault_exists = os.path.exists(self.vault_model.vault_path)

        if vault_exists:
            title_text = "Unlock Existing Vault"
            instruction_text = "Enter your master password and 2FA code to unlock."
        else:
            title_text = "Create New Vault"
            instruction_text = "Set up 2FA first, then create a master password."

        # -- Thẻ thông tin đăng nhập -----------------------------------------
        cred_card = self._create_card(parent, title=title_text)
        ctk.CTkLabel(cred_card, text=instruction_text,
                      font=self.app.FONT_SMALL, text_color="gray60").pack(
            anchor="w", padx=16, pady=(0, 8))

        cred_inner = ctk.CTkFrame(cred_card, fg_color="transparent")
        cred_inner.pack(fill="x", padx=16, pady=(0, 12))
        cred_inner.columnconfigure(1, weight=1)

        ctk.CTkLabel(cred_inner, text="Master Password",
                      font=self.app.FONT_BODY).grid(
            row=0, column=0, columnspan=2, padx=8, pady=(8, 0), sticky="w")
        self.vault_master_pass = ctk.CTkEntry(
            cred_inner, show="*", font=self.app.FONT_BODY,
            placeholder_text="Enter master password")
        self.vault_master_pass.grid(row=1, column=0, columnspan=2,
                                     padx=8, pady=(2, 0), sticky="ew")

        if not vault_exists:
            ctk.CTkLabel(
                cred_inner,
                text="Try a passphrase like \"correct horse battery staple\" — 14+ chars recommended",
                font=self.app.FONT_SMALL, text_color="gray60",
            ).grid(row=2, column=0, columnspan=2, padx=8, pady=(2, 4), sticky="w")
            totp_row = 3
        else:
            totp_row = 2

        ctk.CTkLabel(cred_inner, text="2FA Code (6 digits)",
                      font=self.app.FONT_BODY).grid(
            row=totp_row, column=0, columnspan=2, padx=8, pady=(4, 0), sticky="w")
        self.vault_totp_code = ctk.CTkEntry(
            cred_inner, font=self.app.FONT_BODY,
            placeholder_text="Enter 6-digit TOTP code")
        self.vault_totp_code.grid(row=totp_row + 1, column=0, columnspan=2,
                                   padx=8, pady=(2, 8), sticky="ew")

        # -- Hàng nút thao tác -----------------------------------------------
        unlock_button_text = "Unlock Vault" if vault_exists else "Create Vault"
        self._create_action_row(cred_card, [
            {"text": unlock_button_text, "command": self.unlock_vault,
             "width": 200},
        ])

        # -- Thẻ thiết lập 2FA -----------------------------------------------
        totp_title = "Two-Factor Authentication" if not vault_exists else "2FA Management"
        totp_card = self._create_card(parent, title=totp_title)
        if not vault_exists:
            ctk.CTkLabel(
                totp_card,
                text="First time? Set up 2FA before creating your vault.",
                font=self.app.FONT_SMALL, text_color="gray60",
            ).pack(anchor="w", padx=16, pady=(0, 4))
        self._create_action_row(totp_card, [
            {"text": "Setup 2FA" if not vault_exists else "Reset 2FA (Advanced)",
             "command": self.setup_totp, "width": 200,
             "fg_color": "#475569", "hover_color": "#64748b"},
        ])

    def setup_totp(self):
        secret, uri = self.vault_model.setup_totp()

        window = ctk.CTkToplevel(self.app)
        window.title("Setup 2FA")
        window.geometry("400x500")

        ctk.CTkLabel(
            window,
            text="Scan QR Code with Authenticator",
            font=ctk.CTkFont(size=16, weight="bold")
        ).pack(pady=10)

        qr = qrcode.QRCode(version=1, box_size=10, border=5)
        qr.add_data(uri)
        qr.make(fit=True)
        img = qr.make_image(fill_color="black", back_color="white")

        img = img.resize((300, 300))
        photo = ImageTk.PhotoImage(img)

        label = ctk.CTkLabel(window, text="", image=photo)
        label.image = photo
        label.pack(pady=10)

        ctk.CTkLabel(window, text="Secret Key:").pack(pady=5)
        secret_entry = ctk.CTkEntry(window, width=300)
        secret_entry.insert(0, secret)
        secret_entry.pack(pady=5)

        ctk.CTkButton(
            window,
            text="Copy Secret",
            command=lambda: pyperclip.copy(secret),
            width=150
        ).pack(pady=10)

        self.totp_secret = secret

    def unlock_vault(self):
        master_pass = self.vault_master_pass.get()
        totp_code = self.vault_totp_code.get()

        if not master_pass or not totp_code:
            messagebox.showerror("Error", "Please fill in both master password and 2FA code.")
            return

        # Kiểm tra file vault có tồn tại hay không
        vault_exists = os.path.exists(self.vault_model.vault_path)

        if not vault_exists:
            # Vault mới - bắt buộc phải thiết lập TOTP secret trước
            if not self.totp_secret:
                messagebox.showerror("Error", "Please set up 2FA first before creating your vault.")
                return
            # Kiểm tra độ mạnh mật khẩu master cho vault mới
            valid, msg = PasswordUtils.validate_password_complexity(master_pass)
            if not valid:
                messagebox.showerror("Weak Master Password", msg)
                return
            totp_secret = self.totp_secret
        else:
            # Vault đã có - TOTP secret được lưu trong file vault
            totp_secret = None

        # Thử mở khóa vault
        if self.vault_model.unlock(master_pass, totp_code, totp_secret):
            self.vault_unlocked = True
            # Lưu lại secret từ vault để dùng cho các thao tác tiếp theo
            if self.vault_model.totp_secret:
                self.totp_secret = self.vault_model.totp_secret
            self.show()
        else:
            error_msg = self.vault_model.last_unlock_error or "Invalid credentials or 2FA code."
            messagebox.showerror("Unlock Failed", error_msg)

    def show_vault_main_screen(self, parent):
        # -- Thẻ 1: Tác vụ Vault ---------------------------------------------
        actions_card = self._create_card(parent, title="Vault Actions")
        self._create_action_row(actions_card, [
            {"text": "Add Entry", "command": self.add_vault_entry, "width": 140},
            {"text": "Vault Health", "command": self.show_vault_health, "width": 140,
             "fg_color": "#475569", "hover_color": "#64748b"},
            {"text": "Generate Password", "command": self.show_password_generator,
             "width": 180, "fg_color": "#475569", "hover_color": "#64748b"},
            {"text": "Lock Vault", "command": self.lock_vault, "width": 140,
             "fg_color": "#6b2126", "hover_color": "#991b1b"},
        ])

        # -- Thẻ 2: Tìm kiếm -------------------------------------------------
        search_card = self._create_card(parent, title="Search Entries")
        search_inner = ctk.CTkFrame(search_card, fg_color="transparent")
        search_inner.pack(fill="x", padx=16, pady=(4, 12))
        search_inner.columnconfigure(0, weight=1)

        self.vault_search = ctk.CTkEntry(
            search_inner, font=self.app.FONT_BODY,
            placeholder_text="Search by account name or URL…")
        self.vault_search.grid(row=0, column=0, padx=(8, 4), pady=8, sticky="ew")
        btn_row = ctk.CTkFrame(search_inner, fg_color="transparent")
        btn_row.grid(row=0, column=1, padx=(4, 8), pady=8)
        ctk.CTkButton(
            btn_row, text="Search", command=self.search_vault, width=90,
            fg_color=self.app.ACCENT, hover_color=self.app.ACCENT_HOVER,
        ).pack(side="left", padx=2)
        ctk.CTkButton(
            btn_row, text="Clear", command=self.refresh_vault_list, width=70,
            fg_color="#475569", hover_color="#64748b",
        ).pack(side="left", padx=2)

        # -- Thẻ 3: Danh sách bản ghi ----------------------------------------
        list_card = self._create_card(parent, title="Entries",
                                       fill="both", expand=True)
        self.vault_list_frame = ctk.CTkScrollableFrame(
            list_card, fg_color="transparent")
        self.vault_list_frame.pack(fill="both", expand=True, padx=8, pady=(4, 12))

        self.refresh_vault_list()

    def _render_vault_entries(self, entries):
        """Đổ dữ liệu vào *vault_list_frame* từ danh sách bản ghi được truyền vào."""
        for widget in self.vault_list_frame.winfo_children():
            widget.destroy()

        if not entries:
            ctk.CTkLabel(self.vault_list_frame, text="No entries found.",
                          font=self.app.FONT_BODY, text_color="gray60").pack(
                pady=20)
            return

        for entry in entries:
            entry_frame = ctk.CTkFrame(self.vault_list_frame,
                                        corner_radius=8,
                                        border_width=1,
                                        border_color=self.app.CARD_BORDER)
            entry_frame.pack(fill="x", pady=4, padx=4)

            text = f"{entry['account_name']}  —  {entry['url']}"
            ctk.CTkLabel(entry_frame, text=text, font=self.app.FONT_BODY,
                          anchor="w").pack(side="left", padx=12, fill="x",
                                           expand=True)

            entry_id = entry.get('id')
            btn_frame = ctk.CTkFrame(entry_frame, fg_color="transparent")
            btn_frame.pack(side="right", padx=8, pady=6)

            ctk.CTkButton(
                btn_frame, text="View", width=70,
                command=lambda eid=entry_id: self.view_vault_entry_by_id(eid),
                fg_color=self.app.ACCENT, hover_color=self.app.ACCENT_HOVER,
            ).pack(side="left", padx=3)
            ctk.CTkButton(
                btn_frame, text="Edit", width=70,
                command=lambda eid=entry_id: self.edit_vault_entry(eid),
                fg_color="#475569", hover_color="#64748b",
            ).pack(side="left", padx=3)
            ctk.CTkButton(
                btn_frame, text="Delete", width=70,
                command=lambda eid=entry_id: self.delete_vault_entry_by_id(eid),
                fg_color="#6b2126", hover_color="#991b1b",
            ).pack(side="left", padx=3)

    def refresh_vault_list(self):
        entries = self.vault_model.get_entries()
        self._render_vault_entries(entries)

    def add_vault_entry(self):
        window = ctk.CTkToplevel(self.app)
        window.title("Add Entry")
        window.geometry("500x525")

        ctk.CTkLabel(window, text="Account Name:").pack(pady=5)
        account_entry = ctk.CTkEntry(window, width=400)
        account_entry.pack(pady=5)

        ctk.CTkLabel(window, text="URL:").pack(pady=5)
        url_entry = ctk.CTkEntry(window, width=400)
        url_entry.pack(pady=5)

        ctk.CTkLabel(window, text="Password:").pack(pady=5)
        pass_entry = ctk.CTkEntry(window, width=400, show="*")
        pass_entry.pack(pady=5)

        ctk.CTkLabel(window, text="Category:").pack(pady=5)
        cat_entry = ctk.CTkEntry(window, width=400)
        cat_entry.insert(0, "General")  # Danh mục mặc định
        cat_entry.pack(pady=5)

        ctk.CTkLabel(window, text="Notes:").pack(pady=5)
        notes_entry = ctk.CTkTextbox(window, width=400, height=100)
        notes_entry.pack(pady=5)

        def save():
            # Kiểm tra các trường bắt buộc
            account_name = account_entry.get().strip()
            url = url_entry.get().strip()
            password = pass_entry.get()
            category = cat_entry.get().strip() or "General"
            notes = notes_entry.get("1.0", "end-1c").strip()

            valid, msg = self.vault_model.validate_entry(account_name, password)
            if not valid:
                messagebox.showerror("Validation Error", msg)
                return

            if self.vault_model.add_entry(
                account_name,
                url,
                password,
                notes,
                category
            ):
                self.refresh_vault_list()
                window.destroy()
            else:
                messagebox.showerror("Error", "Failed to add entry")

        ctk.CTkButton(window, text="Save", command=save, width=200).pack(pady=10)

    def edit_vault_entry(self, entry_id):
        """Sửa bản ghi theo UUID."""
        if not entry_id:
            return

        # Tìm bản ghi theo ID
        entry_to_edit = self.vault_model.get_entry_by_id(entry_id)

        if not entry_to_edit:
            messagebox.showerror("Error", "Entry not found")
            return

        window = ctk.CTkToplevel(self.app)
        window.title("Edit Entry")
        window.geometry("500x450")

        ctk.CTkLabel(window, text="Account Name:").pack(pady=5)
        account_entry = ctk.CTkEntry(window, width=400)
        account_entry.insert(0, entry_to_edit.get('account_name', ''))
        account_entry.pack(pady=5)

        ctk.CTkLabel(window, text="URL:").pack(pady=5)
        url_entry = ctk.CTkEntry(window, width=400)
        url_entry.insert(0, entry_to_edit.get('url', ''))
        url_entry.pack(pady=5)

        ctk.CTkLabel(window, text="Password:").pack(pady=5)
        pass_entry = ctk.CTkEntry(window, width=400, show="*")
        pass_entry.insert(0, entry_to_edit.get('password', ''))
        pass_entry.pack(pady=5)

        ctk.CTkLabel(window, text="Category:").pack(pady=5)
        cat_entry = ctk.CTkEntry(window, width=400)
        cat_entry.insert(0, entry_to_edit.get('category', 'General'))
        cat_entry.pack(pady=5)

        ctk.CTkLabel(window, text="Notes:").pack(pady=5)
        notes_entry = ctk.CTkTextbox(window, width=400, height=100)
        notes_entry.insert("1.0", entry_to_edit.get('notes', ''))
        notes_entry.pack(pady=5)

        def save():
            # Kiểm tra các trường bắt buộc
            account_name = account_entry.get().strip()
            url = url_entry.get().strip()
            password = pass_entry.get()
            category = cat_entry.get().strip() or "General"
            notes = notes_entry.get("1.0", "end-1c").strip()

            valid, msg = self.vault_model.validate_entry(account_name, password)
            if not valid:
                messagebox.showerror("Validation Error", msg)
                return

            # Cập nhật bản ghi
            updated_entry = {
                'id': entry_id,  # Giữ nguyên ID
                'account_name': account_name,
                'url': url,
                'password': password,
                'notes': notes,
                'category': category
            }

            if self.vault_model.update_entry(entry_id, updated_entry):
                self.refresh_vault_list()
                window.destroy()
            else:
                messagebox.showerror("Error", "Failed to update entry")

        ctk.CTkButton(window, text="Save", command=save, width=200).pack(pady=10)

    def view_vault_entry_by_id(self, entry_id):
        """Xem bản ghi theo UUID, an toàn khi có dữ liệu trùng."""
        if not entry_id:
            return

        # Tìm bản ghi theo ID
        entry = self.vault_model.get_entry_by_id(entry_id)
        if entry:
            self._show_entry_details(entry, "View Entry")
            return

        messagebox.showerror("Error", "Entry not found")

    def _show_entry_details(self, entry, title):
        """Hàm hỗ trợ hiển thị chi tiết bản ghi, tự ẩn mật khẩu và tự xóa clipboard."""
        window = ctk.CTkToplevel(self.app)
        window.title(title)
        window.geometry("500x450")

        ctk.CTkLabel(window, text=f"Account: {entry['account_name']}").pack(pady=5)
        ctk.CTkLabel(window, text=f"URL: {entry['url']}").pack(pady=5)

        pass_frame = ctk.CTkFrame(window)
        pass_frame.pack(pady=5, fill="x", padx=20)

        pass_label = ctk.CTkLabel(pass_frame, text="Password: ••••••••",
                                   font=self.app.FONT_MONO)
        pass_label.pack(side="left", padx=(8, 4))

        def _copy_password():
            pyperclip.copy(entry['password'])
            messagebox.showinfo("Copied", "Password copied. Clipboard will be cleared in 30 seconds.")
            # Hủy các lịch xóa clipboard cũ để chỉ lần copy mới nhất được áp dụng
            for old_job in self._clipboard_clear_jobs:
                try:
                    self.app.after_cancel(old_job)
                except Exception:
                    pass
            self._clipboard_clear_jobs.clear()
            job = self.app.after(30000, self._clear_clipboard)
            self._clipboard_clear_jobs.append(job)

        ctk.CTkButton(
            pass_frame,
            text="Copy",
            command=_copy_password,
            width=80
        ).pack(side="left", padx=4)

        def _reveal_password():
            pass_label.configure(text=f"Password: {entry['password']}")
            reveal_btn.configure(state="disabled")
            # Tự ẩn lại sau 5 giây
            def _hide():
                try:
                    pass_label.configure(text="Password: ••••••••")
                    reveal_btn.configure(state="normal")
                except Exception:
                    pass
            window.after(5000, _hide)

        reveal_btn = ctk.CTkButton(
            pass_frame,
            text="Reveal (5s)",
            command=_reveal_password,
            width=100,
            fg_color="#475569", hover_color="#64748b",
        )
        reveal_btn.pack(side="left", padx=4)

        strength = PasswordUtils.get_password_strength(entry['password'])
        strength_colors = {
            "Very Weak": "#ef4444", "Weak": "#f97316",
            "Moderate": "#eab308", "Strong": "#22c55e", "Very Strong": "#14b8a6",
        }
        ctk.CTkLabel(window, text=f"Strength: {strength}",
                       text_color=strength_colors.get(strength, "gray60")).pack(pady=2)

        ctk.CTkLabel(window, text=f"Category: {entry.get('category', 'N/A')}").pack(pady=5)
        ctk.CTkLabel(window, text="Notes:").pack(pady=5)
        notes = ctk.CTkTextbox(window, width=400, height=150)
        notes.insert("1.0", entry.get('notes', ''))
        notes.configure(state="disabled")
        notes.pack(pady=5)

    def delete_vault_entry_by_id(self, entry_id):
        """Xóa bản ghi theo UUID, an toàn khi có dữ liệu trùng."""
        if not entry_id:
            return

        # Tìm bản ghi theo ID để hiển thị tên trong hộp xác nhận
        entry = self.vault_model.get_entry_by_id(entry_id)
        entry_name = entry.get('account_name', 'this entry') if entry else 'this entry'

        if messagebox.askyesno("Confirm", f"Delete {entry_name}?"):
            if self.vault_model.delete_entry(entry_id):
                self.refresh_vault_list()
            else:
                messagebox.showerror("Error", "Failed to delete entry")

    def search_vault(self):
        search_term = self.vault_search.get()
        entries = self.vault_model.get_entries(search_term)
        self._render_vault_entries(entries)

    def lock_vault(self):
        self.vault_model.lock()
        self.vault_unlocked = False
        self._generator_history.clear()
        # Hủy các bộ hẹn giờ xóa clipboard còn tồn đọng
        for job_id in self._clipboard_clear_jobs:
            try:
                self.app.after_cancel(job_id)
            except Exception:
                pass
        self._clipboard_clear_jobs.clear()
        self.show()

    def _clear_clipboard(self):
        """Xóa clipboard hệ thống (thực hiện theo khả năng)."""
        try:
            pyperclip.copy("")
        except Exception:
            pass

    def show_vault_health(self):
        """Hiển thị báo cáo sức khỏe Vault dạng gọn trong cửa sổ bật lên."""
        health = self.vault_model.get_vault_health()
        window = ctk.CTkToplevel(self.app)
        window.title("Vault Health")
        window.geometry("600x520")

        ctk.CTkLabel(
            window, text="Vault Health Report",
            font=ctk.CTkFont(size=18, weight="bold"),
        ).pack(pady=(12, 4))

        total = health['total']
        weak_count = len(health['weak'])
        reused_groups = len(health['reused'])
        reused_total = sum(len(v) for v in health['reused'].values())
        short_count = len(health['short'])
        missing_url = len(health['missing_url'])

        # Dòng tóm tắt
        if weak_count == 0 and reused_groups == 0 and short_count == 0:
            summary = f"All {total} entries look good!"
            summary_color = "#22c55e"
        else:
            issues = weak_count + reused_total + short_count
            summary = f"{issues} issue(s) found across {total} entries"
            summary_color = "#f97316"

        ctk.CTkLabel(window, text=summary, text_color=summary_color,
                       font=self.app.FONT_BODY).pack(pady=(0, 8))

        # Khu vực chi tiết có thanh cuộn
        scroll = ctk.CTkScrollableFrame(window, fg_color="transparent")
        scroll.pack(fill="both", expand=True, padx=12, pady=(0, 8))

        def _section(parent, label, entries, color):
            if not entries:
                return
            ctk.CTkLabel(parent, text=label, font=self.app.FONT_SUBTITLE,
                           text_color=color).pack(anchor="w", pady=(8, 2))
            for e in entries:
                row = ctk.CTkFrame(parent, fg_color="transparent")
                row.pack(fill="x", pady=1)
                name = e.get('account_name', '(unnamed)')
                ctk.CTkLabel(row, text=f"  • {name}", font=self.app.FONT_SMALL,
                               anchor="w").pack(side="left", fill="x", expand=True)
                eid = e.get('id')
                if eid:
                    def _edit_from_health(_eid=eid, _w=window):
                        _w.destroy()
                        self.edit_vault_entry(_eid)
                    ctk.CTkButton(
                        row, text="Edit", width=60,
                        command=_edit_from_health,
                        fg_color="#475569", hover_color="#64748b",
                    ).pack(side="right", padx=4)

        _section(scroll, f"Weak passwords ({weak_count})", health['weak'], "#ef4444")
        _section(scroll, f"Short passwords ({short_count})", health['short'], "#f97316")
        _section(scroll, f"Missing URL ({missing_url})", health['missing_url'], "#eab308")

        # Mật khẩu bị tái sử dụng (gom theo nhóm)
        if health['reused']:
            ctk.CTkLabel(scroll,
                           text=f"Reused passwords ({reused_groups} group(s), {reused_total} entries)",
                           font=self.app.FONT_SUBTITLE, text_color="#ef4444").pack(
                anchor="w", pady=(8, 2))
            for _pw, entries in health['reused'].items():
                for e in entries:
                    row = ctk.CTkFrame(scroll, fg_color="transparent")
                    row.pack(fill="x", pady=1)
                    name = e.get('account_name', '(unnamed)')
                    ctk.CTkLabel(row, text=f"  • {name}", font=self.app.FONT_SMALL,
                                   anchor="w").pack(side="left", fill="x", expand=True)
                    eid = e.get('id')
                    if eid:
                        def _edit_reused(_eid=eid, _w=window):
                            _w.destroy()
                            self.edit_vault_entry(_eid)
                        ctk.CTkButton(
                            row, text="Edit", width=60,
                            command=_edit_reused,
                            fg_color="#475569", hover_color="#64748b",
                        ).pack(side="right", padx=4)

        ctk.CTkButton(window, text="Close", command=window.destroy,
                        width=120).pack(pady=8)

    def show_password_generator(self):
        window = ctk.CTkToplevel(self.app)
        window.title("Password Generator")
        window.geometry("550x700")

        ctk.CTkLabel(
            window,
            text="CSPRNG Password Generator",
            font=ctk.CTkFont(size=18, weight="bold")
        ).pack(pady=10)

        ctk.CTkLabel(window, text="Length:").pack(pady=5)
        length_var = ctk.IntVar(value=PasswordUtils.GENERATOR_DEFAULT_LENGTH)
        length_slider = ctk.CTkSlider(
            window, from_=PasswordUtils.GENERATOR_MIN_LENGTH,
            to=PasswordUtils.GENERATOR_MAX_LENGTH,
            variable=length_var, width=400)
        length_slider.pack(pady=5)
        length_label = ctk.CTkLabel(window, text=str(PasswordUtils.GENERATOR_DEFAULT_LENGTH))
        length_label.pack(pady=5)

        def update_length(val):
            length_label.configure(text=str(int(float(val))))

        length_slider.configure(command=update_length)

        uppercase_var = ctk.BooleanVar(value=True)
        ctk.CTkCheckBox(window, text="Uppercase (A-Z)", variable=uppercase_var).pack(pady=5)

        lowercase_var = ctk.BooleanVar(value=True)
        ctk.CTkCheckBox(window, text="Lowercase (a-z)", variable=lowercase_var).pack(pady=5)

        digits_var = ctk.BooleanVar(value=True)
        ctk.CTkCheckBox(window, text="Digits (0-9)", variable=digits_var).pack(pady=5)

        symbols_var = ctk.BooleanVar(value=True)
        ctk.CTkCheckBox(window, text="Symbols (!@#$...)", variable=symbols_var).pack(pady=5)

        result_label = ctk.CTkLabel(window, text="", font=ctk.CTkFont(size=14, weight="bold"))
        result_label.pack(pady=10)

        strength_label = ctk.CTkLabel(window, text="", font=ctk.CTkFont(size=12))
        strength_label.pack(pady=5)

        entropy_label = ctk.CTkLabel(window, text="", font=ctk.CTkFont(size=10))
        entropy_label.pack(pady=5)

        # Session history display
        history_label = ctk.CTkLabel(window, text="Session history (cleared on lock):",
                                      font=self.app.FONT_SMALL, text_color="gray60")
        history_label.pack(pady=(8, 0))
        history_box = ctk.CTkTextbox(window, width=450, height=60,
                                      font=self.app.FONT_SMALL, state="disabled")
        history_box.pack(pady=(2, 5))

        def _refresh_history():
            history_box.configure(state="normal")
            history_box.delete("1.0", "end")
            for i, pw in enumerate(reversed(self._generator_history[-10:]), 1):
                history_box.insert("end", f"{i}. {pw}\n")
            history_box.configure(state="disabled")

        _refresh_history()

        def generate():
            password = PasswordUtils.generate_password(
                length_var.get(),
                uppercase_var.get(),
                lowercase_var.get(),
                digits_var.get(),
                symbols_var.get()
            )
            result_label.configure(text=password)
            self._generator_history.append(password)

            strength = PasswordUtils.get_password_strength(password)
            entropy = PasswordUtils.calculate_entropy(password)

            strength_label.configure(text=f"Strength: {strength}")
            entropy_label.configure(text=f"Entropy: {entropy:.2f} bits")
            _refresh_history()

        def generate_passphrase():
            passphrase = PasswordUtils.generate_passphrase(word_count=5)
            result_label.configure(text=passphrase)
            self._generator_history.append(passphrase)

            strength = PasswordUtils.get_password_strength(passphrase)
            entropy = PasswordUtils.calculate_entropy(passphrase)

            strength_label.configure(text=f"Strength: {strength}")
            entropy_label.configure(text=f"Entropy: {entropy:.2f} bits")
            _refresh_history()

        btn_row = ctk.CTkFrame(window, fg_color="transparent")
        btn_row.pack(pady=5)
        ctk.CTkButton(btn_row, text="Generate Random", command=generate,
                        width=170).pack(side="left", padx=4)
        ctk.CTkButton(btn_row, text="Generate Passphrase", command=generate_passphrase,
                        width=170, fg_color="#475569", hover_color="#64748b").pack(
            side="left", padx=4)

        ctk.CTkButton(
            window,
            text="Copy to Clipboard",
            command=lambda: pyperclip.copy(result_label.cget("text")),
            width=200
        ).pack(pady=5)
