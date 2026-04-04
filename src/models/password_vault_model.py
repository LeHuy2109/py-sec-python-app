import json
import os
import uuid
import pyotp
from typing import List, Dict, Optional, Any, Tuple
from ..utils.crypto_utils import CryptoUtils


class PasswordVaultModel:

    def __init__(self, vault_path: str = "vault.enc"):
        self.vault_path = vault_path
        self.master_key: Optional[bytes] = None
        self.entries: List[Dict[str, str]] = []
        self.totp_secret: Optional[str] = None  # Lưu mã bí mật TOTP vĩnh viễn
        self.vault_metadata: Dict[str, Any] = {}
        self.last_unlock_error: str = ""

    def unlock(self, master_password: str, totp_code: str, totp_secret: Optional[str] = None) -> bool:
        self.last_unlock_error = ""

        # Kiểm tra xem két có tồn tại không
        if not os.path.exists(self.vault_path):
            # Két mới - yêu cầu cung cấp totp_secret
            if not totp_secret:
                self.last_unlock_error = "Please set up 2FA before creating a new vault."
                return False

            # Xác thực mã TOTP với mã bí mật được cung cấp
            totp = pyotp.TOTP(totp_secret)
            if not totp.verify(totp_code):
                self.last_unlock_error = "Invalid 2FA code. Check your authenticator app and try again."
                return False

            # Khởi tạo két mới
            salt = CryptoUtils.secure_random_bytes(32)
            self.master_key = CryptoUtils.derive_key_argon2(master_password, salt, 32)
            self.entries = []
            self.totp_secret = totp_secret
            self.vault_metadata = {
                'version': 1,
                'totp_secret': totp_secret
            }
            self._save_vault(salt)
            return True

        # Két đã tồn tại - tải và xác thực
        try:
            with open(self.vault_path, 'rb') as f:
                # Đọc phần đầu tệp (header)
                magic = f.read(9)
                if magic != b'PASSVAULT':
                    self.last_unlock_error = (
                        "Unknown vault format. Change your vault path or create a new vault."
                    )
                    return False

                salt = f.read(32)
                nonce = f.read(12)
                tag = f.read(16)
                ciphertext = f.read()

                # Tạo khóa và giải mã để lấy siêu dữ liệu
                try:
                    temp_key = CryptoUtils.derive_key_argon2(master_password, salt, 32)
                    plaintext = CryptoUtils.decrypt_aes_gcm(ciphertext, temp_key, nonce, tag)
                except Exception as e:
                    err_name = type(e).__name__
                    if err_name == 'InvalidTag' or 'MAC' in str(e) or 'tag' in str(e).lower():
                        self.last_unlock_error = "Wrong master password."
                    else:
                        self.last_unlock_error = "Vault file appears corrupted or unreadable."
                    self.master_key = None
                    return False

                try:
                    vault_data = json.loads(plaintext.decode('utf-8'))
                except (json.JSONDecodeError, UnicodeDecodeError):
                    self.last_unlock_error = "Vault data is malformed (decrypted but not valid JSON)."
                    CryptoUtils.wipe_memory(temp_key)
                    self.master_key = None
                    return False

                # Trích xuất mã bí mật TOTP từ siêu dữ liệu
                self.vault_metadata = vault_data.get('metadata', {})
                stored_totp_secret = self.vault_metadata.get('totp_secret')

                if not stored_totp_secret:
                    CryptoUtils.wipe_memory(temp_key)
                    self.last_unlock_error = "Vault metadata is missing the 2FA secret."
                    return False

                # Xác thực TOTP
                totp = pyotp.TOTP(stored_totp_secret)
                if not totp.verify(totp_code):
                    CryptoUtils.wipe_memory(temp_key)
                    self.last_unlock_error = "Invalid 2FA code. Check your authenticator app and try again."
                    return False

                # Tải danh sách tài khoản
                self.master_key = temp_key
                self.entries = vault_data.get('entries', [])
                self._ensure_entry_ids()  # Đảm bảo tính tương thích ngược
                self.totp_secret = stored_totp_secret
                return True

        except Exception:
            # Mở khóa thất bại (sai mật khẩu, tệp hỏng hoặc mã TOTP sai)
            self.master_key = None
            if not self.last_unlock_error:
                self.last_unlock_error = "Failed to unlock vault. Check your master password and 2FA code."
            return False

    def lock(self):
        """Khóa két và xóa dữ liệu nhạy cảm khỏi bộ nhớ."""
        if self.master_key:
            CryptoUtils.wipe_memory(self.master_key)
        self.master_key = None
        self.entries = []
        self.totp_secret = None

    @staticmethod
    def validate_entry(account_name: str, password: str) -> Tuple[bool, str]:
        """Kiểm tra các trường thông tin trước khi lưu.

        Trả về:
            Tuple gồm (hợp_lệ, thông_báo_lỗi).
        """
        if not account_name or not account_name.strip():
            return False, "Account name cannot be empty."
        if not password:
            return False, "Password cannot be empty."
        return True, ""

    def add_entry(
        self,
        account_name: str,
        url: str,
        password: str,
        notes: str = "",
        category: str = "General"
    ) -> bool:
        """Thêm một tài khoản mới vào két."""
        if not self.master_key:
            return False

        valid, _ = self.validate_entry(account_name, password)
        if not valid:
            return False

        entry = {
            'id': str(uuid.uuid4()),  # Thêm ID duy nhất
            'account_name': account_name,
            'url': url,
            'password': password,
            'notes': notes,
            'category': category
        }
        self.entries.append(entry)
        return self._save_vault(self._get_current_salt())

    def get_entries(self, search_term: str = "", category: str = "") -> List[Dict[str, str]]:
        # Lấy danh sách tài khoản, có hỗ trợ tìm kiếm và lọc theo danh mục.
        if not self.master_key:
            return []

        filtered = self.entries

        if category:
            filtered = [e for e in filtered if e.get('category', '') == category]

        if search_term:
            search_lower = search_term.lower()
            filtered = [
                e for e in filtered
                if search_lower in e.get('account_name', '').lower()
                or search_lower in e.get('url', '').lower()
                or search_lower in e.get('notes', '').lower()
            ]

        return filtered

    def delete_entry(self, entry_id: str) -> bool:
        """Xóa tài khoản bằng UUID thay vì chỉ số index."""
        if not self.master_key:
            return False

        for i, entry in enumerate(self.entries):
            if entry.get('id') == entry_id:
                del self.entries[i]
                return self._save_vault(self._get_current_salt())

        return False

    def update_entry(self, entry_id: str, updated_entry: Dict[str, str]) -> bool:
        """Cập nhật tài khoản bằng UUID."""
        if not self.master_key:
            return False

        valid, _ = self.validate_entry(
            updated_entry.get('account_name', ''),
            updated_entry.get('password', ''),
        )
        if not valid:
            return False

        # Tìm tài khoản theo ID
        for i, entry in enumerate(self.entries):
            if entry.get('id') == entry_id:
                # Giữ nguyên ID
                updated_entry['id'] = entry_id
                self.entries[i] = updated_entry
                return self._save_vault(self._get_current_salt())

        return False

    def _save_vault(self, salt: bytes) -> bool:
        """Mã hóa và lưu két vào đĩa."""
        if not self.master_key:
            return False

        try:
            # Cập nhật siêu dữ liệu
            self.vault_metadata['totp_secret'] = self.totp_secret

            # lưu siêu dữ liệu + danh sách tài khoản
            vault_data = {
                'metadata': self.vault_metadata,
                'entries': self.entries
            }

            data = json.dumps(vault_data).encode('utf-8')
            ciphertext, nonce, tag = CryptoUtils.encrypt_aes_gcm(data, self.master_key)

            with open(self.vault_path, 'wb') as f:
                # Ghi header: PASSVAULT
                f.write(b'PASSVAULT')
                f.write(salt)
                f.write(nonce)
                f.write(tag)
                f.write(ciphertext)

            return True
        except Exception:
            # Lưu két thất bại (lỗi I/O hoặc lỗi mã hóa)
            return False

    def _get_current_salt(self) -> bytes:
        """Lấy giá trị salt hiện tại từ tệp két."""
        if os.path.exists(self.vault_path):
            with open(self.vault_path, 'rb') as f:
                magic = f.read(9)
                if magic == b'PASSVAULT':
                    # Định dạng mới - đọc salt ngay sau header
                    return f.read(32)
        return CryptoUtils.secure_random_bytes(32)

    def get_entry_by_id(self, entry_id: str) -> Optional[Dict[str, str]]:
        """Trả về một tài khoản cụ thể theo UUID, hoặc None nếu không tìm thấy."""
        for entry in self.entries:
            if entry.get('id') == entry_id:
                return entry
        return None

    def get_vault_health(self) -> Dict[str, Any]:
        """Phân tích các tài khoản trong két và trả về báo cáo sức khỏe mật khẩu.

        Trả về một từ điển gồm:
            weak             – danh sách tài khoản có mật khẩu Cực yếu hoặc Yếu
            reused           – ánh xạ mật khẩu -> danh sách tài khoản dùng chung mật khẩu đó
            short            – danh sách tài khoản có mật khẩu < 10 ký tự
            missing_url      – các tài khoản để trống URL
            missing_category – các tài khoản chưa có danh mục hoặc dùng danh mục mặc định
            total            – tổng số tài khoản
        """
        from ..utils.password_utils import PasswordUtils

        weak: List[Dict[str, str]] = []
        short: List[Dict[str, str]] = []
        missing_url: List[Dict[str, str]] = []
        missing_category: List[Dict[str, str]] = []
        password_map: Dict[str, List[Dict[str, str]]] = {}

        for entry in self.entries:
            pw = entry.get('password', '')

            # Kiểm tra độ mạnh mật khẩu
            strength = PasswordUtils.get_password_strength(pw)
            if strength in ("Very Weak", "Weak"):
                weak.append(entry)

            # Kiểm tra độ dài mật khẩu
            if len(pw) < PasswordUtils.MIN_LENGTH:
                short.append(entry)

            # Theo dõi việc sử dụng lại mật khẩu
            if pw:
                password_map.setdefault(pw, []).append(entry)

            # Kiểm tra các trường thông tin bị thiếu
            if not entry.get('url', '').strip():
                missing_url.append(entry)
            cat = entry.get('category', '').strip()
            if not cat or cat == 'General':
                missing_category.append(entry)

        reused = {pw: entries for pw, entries in password_map.items() if len(entries) > 1}

        return {
            'weak': weak,
            'reused': reused,
            'short': short,
            'missing_url': missing_url,
            'missing_category': missing_category,
            'total': len(self.entries),
        }

    def _ensure_entry_ids(self):
        """Đảm bảo tất cả các tài khoản đều có ID duy nhất để tương thích ngược."""
        needs_save = False
        for entry in self.entries:
            if 'id' not in entry:
                entry['id'] = str(uuid.uuid4())
                needs_save = True

        # Tự động lưu nếu chúng ta vừa thêm ID để duy trì tính nhất quán
        if needs_save and self.master_key:
            self._save_vault(self._get_current_salt())

    @staticmethod
    def setup_totp() -> tuple[str, str]:
        """Khởi tạo mã bí mật TOTP và URI để quét mã QR."""

        secret = pyotp.random_base32()
        totp = pyotp.TOTP(secret)
        provisioning_uri = totp.provisioning_uri(
            name="Crypto App Vault",
            issuer_name="PySec"
        )
        return secret, provisioning_uri