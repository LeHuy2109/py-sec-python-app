import customtkinter as ctk

from src.controllers.file_encryption_controller import FileEncryptionController
from src.controllers.text_encryption_controller import TextEncryptionController
from src.models.password_vault_model import PasswordVaultModel
from src.views import (
    FileEncryptionView,
    TextEncryptionView,
    VaultView,
    FileWiperView,
    HashView,
)

ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")


class CryptoApp(ctk.CTk):

    # Thiết kế giao diện và màu sắc
    ACCENT = "#0d9488"           # Màu chủ đạo
    ACCENT_HOVER = "#0f766e"     # Màu khi hover
    ACCENT_LIGHT = "#14b8a6"     # Màu nhấn mạnh sáng hơn
    SIDEBAR_BG = "#1a1f2e"       # Màu nền sidebar
    SIDEBAR_ACTIVE = "#0d9488"   # Màu nền khi tab active
    CARD_BORDER = "#334155"      # Màu viền card

    FONT_TITLE = ("Segoe UI", 22, "bold")       # Font cho tiêu đề chính
    FONT_SUBTITLE = ("Segoe UI", 15, "bold")    # Font cho tiêu đề phụ
    FONT_BODY = ("Segoe UI", 13)                # Font cho nội dung chính
    FONT_MONO = ("Consolas", 13)                # Font monospace cho hiển thị mã và đường dẫn
    FONT_SMALL = ("Segoe UI", 11)               # Font nhỏ hơn cho chú thích và thông tin phụ

    SIDEBAR_WIDTH = 200                 # Độ rộng của sidebar   

    def __init__(self):
        super().__init__()

        self.title("PySec Cryptographic Application")   # Tiêu đề của ứng dụng
        self.geometry("1100x750")                       # Kích thước ban đầu của cửa sổ 
        self.minsize(900, 600)                          # Kích thước tối thiểu của cửa sổ

        # Khởi tạo controllers, models và views
        self.file_controller = FileEncryptionController()
        self.text_controller = TextEncryptionController()
        self.vault_model = PasswordVaultModel()

        self.file_view = FileEncryptionView(self, self.file_controller)
        self.text_view = TextEncryptionView(self, self.text_controller)
        self.vault_view = VaultView(self, self.vault_model)
        self.wiper_view = FileWiperView(self)
        self.hash_view = HashView(self)

        # Biến để theo dõi tab hiện tại và các nút điều hướng
        self._nav_buttons: dict[str, ctk.CTkButton] = {}
        self._active_tab: str = ""

        self.create_sidebar()
        self.create_main_area()

        self.show_file_encryption_frame()

    # Sidebar và layout chính
    def create_sidebar(self):
        self.sidebar = ctk.CTkFrame(
            self, width=self.SIDEBAR_WIDTH, corner_radius=0,
            fg_color=self.SIDEBAR_BG,
        )
        self.sidebar.pack(side="left", fill="y", padx=0, pady=0)
        self.sidebar.pack_propagate(False)

        ctk.CTkLabel(
            self.sidebar, text="PySec",
            font=ctk.CTkFont(size=20, weight="bold"),
            text_color=self.ACCENT_LIGHT,
        ).pack(pady=(24, 4), padx=10)
        ctk.CTkLabel(
            self.sidebar, text="Security Suite",
            font=ctk.CTkFont(size=11),
            text_color="gray60",
        ).pack(pady=(0, 20), padx=10)

        nav_items = [
            ("file_enc", "File Encryption", self.show_file_encryption_frame),
            ("text_enc", "Text Encryption", self.show_text_encryption_frame),
            ("vault",    "Password Vault",  self.show_vault_frame),
            ("wipe",     "File Wiper",      self.show_wiper_frame),
            ("hash",     "Hash Verification", self.show_hash_frame),
        ]
        for key, label, cmd in nav_items:
            btn = ctk.CTkButton(
                self.sidebar, text=label, command=cmd,
                corner_radius=8, height=36,
                fg_color="transparent",
                hover_color=self.ACCENT_HOVER,
                anchor="w",
            )
            btn.pack(pady=3, padx=12, fill="x")
            self._nav_buttons[key] = btn

        self.btn_file_enc = self._nav_buttons["file_enc"]
        self.btn_text_enc = self._nav_buttons["text_enc"]
        self.btn_vault    = self._nav_buttons["vault"]
        self.btn_wipe     = self._nav_buttons["wipe"]
        self.btn_hash     = self._nav_buttons["hash"]

        spacer = ctk.CTkFrame(self.sidebar, fg_color="transparent")
        spacer.pack(fill="both", expand=True)

        self.theme_switch = ctk.CTkSwitch(
            self.sidebar, text="Dark Mode",
            command=self.toggle_theme,
            progress_color=self.ACCENT,
        )
        self.theme_switch.pack(pady=18, padx=16, anchor="w")
        self.theme_switch.select()

    def _set_active_tab(self, key: str):
        self._active_tab = key
        for k, btn in self._nav_buttons.items():
            if k == key:
                btn.configure(fg_color=self.SIDEBAR_ACTIVE, text_color="white")
            else:
                btn.configure(fg_color="transparent", text_color="gray80")

    def create_main_area(self):
        self.main_area = ctk.CTkFrame(self, corner_radius=0)
        self.main_area.pack(side="right", fill="both", expand=True, padx=0, pady=0)

    def toggle_theme(self):
        if self.theme_switch.get():
            ctk.set_appearance_mode("dark")
        else:
            ctk.set_appearance_mode("light")

    def clear_main_area(self):
        for widget in self.main_area.winfo_children():
            widget.destroy()

    # Tạo header cho mỗi trang
    def _create_page_header(self, parent, title, subtitle=None):
        hdr = ctk.CTkFrame(parent, fg_color="transparent")
        hdr.pack(fill="x", padx=24, pady=(18, 4))
        ctk.CTkLabel(hdr, text=title, font=self.FONT_TITLE,
                      text_color=self.ACCENT_LIGHT).pack(anchor="w")
        if subtitle:
            ctk.CTkLabel(hdr, text=subtitle, font=self.FONT_SMALL,
                          text_color="gray60").pack(anchor="w", pady=(2, 0))
        return hdr
    
    # Tạo card để chứa nội dung chính
    def _create_card(self, parent, title=None, **pack_kw):
        defaults = dict(fill="x", padx=24, pady=8)
        defaults.update(pack_kw)
        card = ctk.CTkFrame(parent, corner_radius=10,
                            border_width=1, border_color=self.CARD_BORDER)
        card.pack(**defaults)
        if title:
            ctk.CTkLabel(card, text=title, font=self.FONT_SUBTITLE).pack(
                anchor="w", padx=16, pady=(12, 4))
        return card

    # Tạo hàng chứa các nút hành động
    def _create_action_row(self, parent, buttons):
        row = ctk.CTkFrame(parent, fg_color="transparent")
        row.pack(pady=12)
        btn_map: dict[str, ctk.CTkButton] = {}
        for spec in buttons:
            btn = ctk.CTkButton(
                row,
                text=spec["text"],
                command=spec["command"],
                width=spec.get("width", 160),
                height=spec.get("height", 36),
                state=spec.get("state", "normal"),
                fg_color=spec.get("fg_color", self.ACCENT),
                hover_color=spec.get("hover_color", self.ACCENT_HOVER),
            )
            btn.pack(side="left", padx=6)
            btn_map[spec["text"]] = btn
        return row, btn_map

    def show_file_encryption_frame(self):
        self.file_view.show()

    def show_text_encryption_frame(self):
        self.text_view.show()

    def show_vault_frame(self):
        self.vault_view.show()

    def show_wiper_frame(self):
        self.wiper_view.show()

    def show_hash_frame(self):
        self.hash_view.show()


if __name__ == "__main__":
    app = CryptoApp()
    app.mainloop()
