import os
import threading
import customtkinter as ctk
from tkinter import filedialog, messagebox
import pyperclip

from src.utils.crypto_utils import CryptoUtils
from src.utils.task_coordinator import TaskContext
from src.views.base_view import BaseView


class HashView(BaseView):

    def __init__(self, app: ctk.CTk):
        super().__init__(app)
        self.hash_compute_task = TaskContext()

    def show(self):
        self.app.clear_main_area()
        self.app._set_active_tab("hash")

        self.frame = ctk.CTkFrame(self.app.main_area, fg_color="transparent")
        self.frame.pack(fill="both", expand=True)

        self._create_page_header(self.frame, "File Integrity Verification",
                                  "Compute and compare cryptographic hashes")

        # -- Thẻ 1: Chọn tệp và thuật toán băm ----------------------------------
        file_card = self._create_card(self.frame, title="File & Algorithm")
        fc_inner = ctk.CTkFrame(file_card, fg_color="transparent")
        fc_inner.pack(fill="x", padx=16, pady=(4, 12))
        fc_inner.columnconfigure(1, weight=1)

        ctk.CTkLabel(fc_inner, text="Source file", font=self.app.FONT_BODY).grid(
            row=0, column=0, columnspan=3, padx=8, pady=(8, 0), sticky="w")
        self.hash_file_entry = ctk.CTkEntry(
            fc_inner, placeholder_text="Select file to hash…",
            font=self.app.FONT_BODY,
        )
        self.hash_file_entry.grid(row=1, column=0, columnspan=2, padx=(8, 4),
                                   pady=(2, 8), sticky="ew")
        ctk.CTkButton(
            fc_inner, text="Browse", command=self.browse_hash_file,
            width=90, fg_color=self.app.ACCENT, hover_color=self.app.ACCENT_HOVER,
        ).grid(row=1, column=2, padx=(4, 8), pady=(2, 8))

        ctk.CTkLabel(fc_inner, text="Algorithm", font=self.app.FONT_BODY).grid(
            row=2, column=0, columnspan=3, padx=8, pady=(4, 0), sticky="w")
        self.hash_algorithm = ctk.CTkOptionMenu(
            fc_inner,
            values=["sha256", "sha3-256", "blake2b"],
        )
        self.hash_algorithm.grid(row=3, column=0, columnspan=2, padx=8,
                                  pady=(2, 8), sticky="ew")

        # -- Nhóm nút thao tác --------------------------------------------------
        _, btn_map = self._create_action_row(self.frame, [
            {"text": "Compute Hash", "command": self.compute_hash, "width": 140},
            {"text": "Copy Hash",
             "command": lambda: pyperclip.copy(self.hash_result.get("1.0", "end-1c")),
             "width": 120, "fg_color": "#475569", "hover_color": "#64748b"},
            {"text": "Export Checksum", "command": self.export_checksum, "width": 150,
             "fg_color": "#475569", "hover_color": "#64748b"},
            {"text": "Load Checksum", "command": self.load_checksum, "width": 140,
             "fg_color": "#475569", "hover_color": "#64748b"},
        ])
        self.btn_compute_hash = btn_map["Compute Hash"]

        # -- Tiến trình và trạng thái -------------------------------------------
        status_card = self._create_card(self.frame)
        status_inner = ctk.CTkFrame(status_card, fg_color="transparent")
        status_inner.pack(fill="x", padx=16, pady=(8, 12))

        self.hash_progress = ctk.CTkProgressBar(status_inner,
                                                  progress_color=self.app.ACCENT)
        self.hash_progress.pack(fill="x", pady=(0, 6))
        self.hash_progress.set(0)

        self.hash_status_label = ctk.CTkLabel(
            status_inner, text="Ready", font=self.app.FONT_BODY,
            text_color="gray60",
        )
        self.hash_status_label.pack(anchor="w")

        # -- Thẻ 2: Giá trị băm đã tính -----------------------------------------
        result_card = self._create_card(self.frame, title="Computed Hash")
        self.hash_result = ctk.CTkTextbox(result_card, height=60,
                                           font=self.app.FONT_MONO)
        self.hash_result.pack(fill="x", padx=14, pady=(4, 10))

        # -- Thẻ 3: So sánh với giá trị băm mong đợi ----------------------------
        verify_card = self._create_card(self.frame, title="Verify Against Expected Hash")
        v_inner = ctk.CTkFrame(verify_card, fg_color="transparent")
        v_inner.pack(fill="x", padx=16, pady=(4, 12))

        ctk.CTkLabel(v_inner, text="Expected hash", font=self.app.FONT_BODY).pack(
            anchor="w", pady=(4, 2))
        self.hash_verify_entry = ctk.CTkEntry(
            v_inner, font=self.app.FONT_MONO,
            placeholder_text="Paste expected hash value…",
        )
        self.hash_verify_entry.pack(fill="x", pady=(0, 8))

        verify_row = ctk.CTkFrame(v_inner, fg_color="transparent")
        verify_row.pack(fill="x")
        ctk.CTkButton(
            verify_row, text="Verify", command=self.verify_hash,
            width=150, fg_color=self.app.ACCENT, hover_color=self.app.ACCENT_HOVER,
        ).pack(side="left")
        ctk.CTkButton(
            verify_row, text="Verify Manifest", command=self.verify_manifest,
            width=150, fg_color="#475569", hover_color="#64748b",
        ).pack(side="left", padx=(8, 0))
        self.hash_verify_label = ctk.CTkLabel(
            verify_row, text="", font=ctk.CTkFont(size=14, weight="bold"),
        )
        self.hash_verify_label.pack(side="left", padx=12)

    def browse_hash_file(self):
        filename = filedialog.askopenfilename()
        if filename:
            self.hash_file_entry.delete(0, 'end')
            self.hash_file_entry.insert(0, filename)

    def compute_hash(self):
        # Kiểm tra xem tác vụ đã chạy hay chưa
        if not self.hash_compute_task.start():
            messagebox.showwarning("Busy", "Hash computation is already in progress")
            return

        file_path = self.hash_file_entry.get()
        algorithm = self.hash_algorithm.get()

        if not file_path:
            self.hash_compute_task.finish()
            messagebox.showerror("Error", "Please select a file")
            return

        # Tắt nút trong lúc đang xử lý
        self.app.after(0, lambda: self.btn_compute_hash.configure(state="disabled"))
        self.app.after(0, lambda: self.hash_status_label.configure(text="Computing hash..."))
        self.app.after(0, lambda: self.hash_progress.set(0))

        def progress_callback(bytes_processed, total_bytes):
            # Cập nhật thanh tiến trình theo số byte đã xử lý
            if total_bytes > 0:
                progress = bytes_processed / total_bytes
                self.app.after(0, lambda: self.hash_progress.set(progress))
                percent = int(progress * 100)
                self.app.after(0, lambda: self.hash_status_label.configure(text=f"Computing hash... {percent}%"))

        def run_hash():
            try:
                # Tính giá trị băm theo từng khối và báo tiến trình ra ngoài
                hash_value = CryptoUtils.compute_file_hash(file_path, algorithm, progress_callback)
                # Cập nhật giao diện từ luồng chính
                self.app.after(0, lambda: self.hash_result.delete("1.0", "end"))
                self.app.after(0, lambda: self.hash_result.insert("1.0", hash_value))
                self.app.after(0, lambda: self.hash_status_label.configure(text="Hash computed successfully!"))
                self.app.after(0, lambda: self.hash_progress.set(1.0))
            except Exception as e:
                self.app.after(0, lambda: self.hash_status_label.configure(text="Hash computation failed"))
                self.app.after(0, lambda: messagebox.showerror("Error", f"Failed to compute hash: {str(e)}"))

            self.app.after(0, lambda: self.btn_compute_hash.configure(state="normal"))
            self.hash_compute_task.finish()

        thread = threading.Thread(target=run_hash, daemon=True)
        thread.start()

    def verify_hash(self):
        file_path = self.hash_file_entry.get().strip()
        expected = self.hash_verify_entry.get().strip()
        algorithm = self.hash_algorithm.get()

        if not expected:
            messagebox.showerror("Error", "Please enter an expected hash for comparison")
            return

        if not file_path or not os.path.isfile(file_path):
            messagebox.showerror("Error", "Please select a valid source file so the hash can be recomputed")
            return

        # Luôn tính lại giá trị băm trực tiếp từ tệp để tránh so sánh nhầm dữ liệu cũ
        try:
            current_hash = CryptoUtils.compute_file_hash(file_path, algorithm)
        except Exception as e:
            messagebox.showerror("Error", f"Failed to compute hash: {e}")
            return

        # Cập nhật lại ô hiển thị bằng giá trị băm vừa tính
        self.hash_result.delete("1.0", "end")
        self.hash_result.insert("1.0", current_hash)

        if current_hash.lower() == expected.lower():
            self.hash_verify_label.configure(text="\u2713 Hash Match \u2014 Computed hash matches expected value", text_color="green")
            messagebox.showinfo("Success", "Hash verification successful!\n\nThe computed hash matches the expected value you provided.")
        else:
            self.hash_verify_label.configure(text="\u2717 Hash Mismatch \u2014 Values do not match", text_color="red")
            messagebox.showwarning("Warning", "Hash verification failed!\n\nThe computed hash does not match the expected value.\nThis may indicate file modification or an incorrect expected hash.")

    def export_checksum(self):
        file_path = self.hash_file_entry.get().strip()
        algorithm = self.hash_algorithm.get()

        if not file_path or not os.path.isfile(file_path):
            messagebox.showerror("Error", "Please select a valid source file first")
            return

        try:
            sidecar = CryptoUtils.export_checksum(file_path, algorithm)
            messagebox.showinfo("Exported", f"Checksum sidecar written to:\n{sidecar}")
        except Exception as e:
            messagebox.showerror("Error", f"Failed to export checksum: {e}")

    def load_checksum(self):
        sidecar_path = filedialog.askopenfilename(
            title="Select checksum sidecar file",
            filetypes=[
                ("Checksum files", "*.sha256 *.sha3-256 *.blake2b"),
                ("All files", "*.*"),
            ],
        )
        if not sidecar_path:
            return

        try:
            stored_hash, filename = CryptoUtils.load_checksum(sidecar_path)
            self.hash_verify_entry.delete(0, "end")
            self.hash_verify_entry.insert(0, stored_hash)

            algo = CryptoUtils.detect_algorithm_from_sidecar(sidecar_path)
            if algo:
                self.hash_algorithm.set(algo)

            messagebox.showinfo("Loaded", f"Loaded checksum for: {filename}\nAlgorithm: {algo or 'unknown'}")
        except Exception as e:
            messagebox.showerror("Error", f"Failed to load checksum: {e}")

    def verify_manifest(self):
        manifest_path = filedialog.askopenfilename(
            title="Select manifest file",
            filetypes=[
                ("Manifest files", "*.sha256 *.sha3-256 *.blake2b"),
                ("All files", "*.*"),
            ],
        )
        if not manifest_path:
            return

        try:
            results = CryptoUtils.verify_manifest(manifest_path)
        except Exception as e:
            messagebox.showerror("Error", f"Failed to verify manifest: {e}")
            return

        passed = sum(1 for r in results if r['match'])
        total = len(results)
        lines = [f"Results: {passed}/{total} files match\n"]
        for r in results:
            status = "\u2713" if r['match'] else "\u2717"
            lines.append(f"  {status}  {r['file']}")

        if passed == total:
            messagebox.showinfo("Manifest Verified", "\n".join(lines))
        else:
            messagebox.showwarning("Manifest Mismatch", "\n".join(lines))
