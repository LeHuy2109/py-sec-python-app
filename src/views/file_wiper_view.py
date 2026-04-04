import os
import threading
import customtkinter as ctk
from tkinter import filedialog, messagebox

from src.utils.file_wiper import FileWiper
from src.utils.task_coordinator import TaskContext
from src.views.base_view import BaseView


class FileWiperView(BaseView):

    def __init__(self, app: ctk.CTk):
        super().__init__(app)
        self.file_wipe_task = TaskContext()

    def show(self):
        self.app.clear_main_area()
        self.app._set_active_tab("wipe")

        self.frame = ctk.CTkFrame(self.app.main_area, fg_color="transparent")
        self.frame.pack(fill="both", expand=True)

        self._create_page_header(self.frame, "Secure File Wiper",
                                  "Overwrite and delete files (best-effort)")

        # -- Thẻ 1: Chọn tệp cần xóa --------------------------------------------
        file_card = self._create_card(self.frame, title="Target File")
        fc_inner = ctk.CTkFrame(file_card, fg_color="transparent")
        fc_inner.pack(fill="x", padx=16, pady=(4, 12))
        fc_inner.columnconfigure(1, weight=1)

        ctk.CTkLabel(fc_inner, text="File to wipe", font=self.app.FONT_BODY).grid(
            row=0, column=0, columnspan=3, padx=8, pady=(8, 0), sticky="w")
        self.wipe_file_entry = ctk.CTkEntry(
            fc_inner, font=self.app.FONT_BODY,
            placeholder_text="Select file to securely wipe…")
        self.wipe_file_entry.grid(row=1, column=0, columnspan=2, padx=(8, 4),
                                   pady=(2, 8), sticky="ew")
        ctk.CTkButton(
            fc_inner, text="Browse", command=self.browse_wipe_file,
            width=90, fg_color=self.app.ACCENT, hover_color=self.app.ACCENT_HOVER,
        ).grid(row=1, column=2, padx=(4, 8), pady=(2, 8))

        # -- Thẻ 2: Chọn phương pháp xóa ----------------------------------------
        method_card = self._create_card(self.frame, title="Wipe Method")
        method_inner = ctk.CTkFrame(method_card, fg_color="transparent")
        method_inner.pack(fill="x", padx=16, pady=(4, 12))

        method_values = [FileWiper.METHODS[m]['label'] for m in ('quick', 'dod', 'gutmann')]
        self.wipe_method = ctk.CTkOptionMenu(
            method_inner,
            values=method_values,
            font=self.app.FONT_BODY,
        )
        self.wipe_method.pack(fill="x", padx=8, pady=(8, 4))

        method_desc = "  \u2022  ".join(
            f"{FileWiper.METHODS[m]['label']}: {FileWiper.METHODS[m]['description']}"
            for m in ('quick', 'dod', 'gutmann')
        )
        ctk.CTkLabel(method_inner, text=method_desc,
                      font=self.app.FONT_SMALL, text_color="gray60",
                      wraplength=700, justify="left").pack(
            anchor="w", padx=8, pady=(2, 8))

        # -- Thẻ 3: Cảnh báo và giải thích --------------------------------------
        warn_card = self._create_card(self.frame, title="\u26a0 Important Limitations")
        warn_inner = ctk.CTkFrame(warn_card, fg_color="transparent")
        warn_inner.pack(fill="x", padx=16, pady=(4, 12))

        warnings = [
            "SSDs, USB flash drives, and SD cards use wear-leveling \u2014 "
            "overwriting the logical file does NOT erase the underlying flash cells. "
            "Data may still be recoverable with specialised tools.",
            "File-system journaling (ext4, NTFS, APFS) and copy-on-write file systems "
            "(Btrfs, ZFS) may retain prior copies of data.",
            "Cloud-synced or backed-up files may have additional copies elsewhere.",
            "This tool provides best-effort overwrite-and-delete. "
            "It does not guarantee that data is unrecoverable on any storage medium.",
            "For sensitive data on flash-based storage, consider full-disk encryption "
            "with secure key destruction, or physical destruction of the device.",
        ]
        for w in warnings:
            ctk.CTkLabel(warn_inner, text=f"\u2022  {w}", font=self.app.FONT_SMALL,
                          text_color="#d97706", wraplength=700,
                          justify="left").pack(anchor="w", padx=8, pady=2)

        # -- Hàng nút thao tác --------------------------------------------------
        _, btn_map = self._create_action_row(self.frame, [
            {"text": "Wipe File", "command": self.wipe_file,
             "width": 200, "height": 40,
             "fg_color": "#6b2126", "hover_color": "#991b1b"},
        ])
        self.btn_wipe_file = btn_map["Wipe File"]

        # -- Thẻ 4: Tiến trình và trạng thái -----------------------------------
        status_card = self._create_card(self.frame)
        status_inner = ctk.CTkFrame(status_card, fg_color="transparent")
        status_inner.pack(fill="x", padx=16, pady=(8, 12))

        self.wipe_progress = ctk.CTkProgressBar(status_inner,
                                                  progress_color=self.app.ACCENT)
        self.wipe_progress.pack(fill="x", pady=(0, 6))
        self.wipe_progress.set(0)

        self.wipe_status_label = ctk.CTkLabel(
            status_inner, text="Select a file and method to begin",
            font=self.app.FONT_BODY, text_color="gray60")
        self.wipe_status_label.pack(anchor="w")

    def browse_wipe_file(self):
        filename = filedialog.askopenfilename()
        if filename:
            self.wipe_file_entry.delete(0, 'end')
            self.wipe_file_entry.insert(0, filename)

    def wipe_file(self):
        # Kiểm tra xem tác vụ đã chạy hay chưa
        if not self.file_wipe_task.start():
            messagebox.showwarning("Busy", "File wipe is already in progress")
            return

        file_path = self.wipe_file_entry.get()
        method_label = self.wipe_method.get()

        # Đổi nhãn đang hiển thị về mã phương pháp thật bên trong
        _label_to_key = {info['label']: key for key, info in FileWiper.METHODS.items()}
        method = _label_to_key.get(method_label)
        if method is None:
            self.file_wipe_task.finish()
            messagebox.showerror("Error", "Unknown wipe method selected")
            return

        # Kiểm tra dữ liệu đầu vào trước khi xóa
        error = FileWiper.validate_file_path(file_path)
        if error:
            self.file_wipe_task.finish()
            messagebox.showerror("Error", error)
            return

        try:
            file_size = os.path.getsize(file_path)
            file_name = os.path.basename(file_path)
            size_mb = file_size / (1024 * 1024)
            method_info = FileWiper.METHODS[method]

            confirm_msg = (
                f"You are about to wipe:\n\n"
                f"File: {file_name}\n"
                f"Size: {size_mb:.2f} MB ({file_size:,} bytes)\n"
                f"Method: {method_info['label']} ({method_info['passes']} pass{'es' if method_info['passes'] > 1 else ''})\n\n"
                f"This operation will:\n"
                f"\u2022 Overwrite the file content\n"
                f"\u2022 Delete the file from disk\n\n"
                f"NOTE: {FileWiper.SSD_WARNING}\n\n"
                f"This action cannot be undone. Continue?"
            )
        except Exception as e:
            self.file_wipe_task.finish()
            messagebox.showerror("Error", f"Cannot access file: {str(e)}")
            return

        if not messagebox.askyesno("Confirm File Wipe", confirm_msg):
            self.file_wipe_task.finish()
            return

        # Tắt nút trong lúc đang xử lý
        self.app.after(0, lambda: self.btn_wipe_file.configure(state="disabled"))

        def progress_callback(progress):
            # Dùng after() để cập nhật giao diện từ luồng chính
            self.app.after(0, lambda: self.wipe_progress.set(progress / 100))
            self.app.after(0, lambda: self.wipe_status_label.configure(text=f"Wiping... {progress}%"))

        def run_wipe():
            success = FileWiper.wipe_file(file_path, method, progress_callback)
            if success:
                self.app.after(0, lambda: self.wipe_progress.set(1.0))
                self.app.after(0, lambda: self.wipe_status_label.configure(
                    text=f"Wipe completed ({FileWiper.METHODS[method]['label']})"))
                self.app.after(0, lambda: messagebox.showinfo(
                    "Wipe Complete",
                    f"File overwrite-and-delete completed.\n\n"
                    f"Note: {FileWiper.SSD_WARNING}"))
            else:
                self.app.after(0, lambda: self.wipe_status_label.configure(text="Wipe Failed"))
                self.app.after(0, lambda: messagebox.showerror("Error", "Failed to wipe file. The file may be in use or inaccessible."))

            self.app.after(0, lambda: self.btn_wipe_file.configure(state="normal"))
            self.file_wipe_task.finish()

        thread = threading.Thread(target=run_wipe, daemon=True)
        thread.start()
