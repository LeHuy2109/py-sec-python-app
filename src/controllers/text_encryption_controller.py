import time
import base64
from typing import Tuple, Dict, Any
from ..utils.crypto_utils import CryptoUtils


class TextEncryptionController:

    def encrypt_text(
        self,
        text: str,
        password: str,
        algorithm: str,
        output_encoding: str = "base64"
    ) -> Tuple[bool, str, Dict[str, Any]]:
        try:
            start_time = time.perf_counter()
            data = text.encode('utf-8')

            # Mật mã cổ điển không cần muối ngẫu nhiên và không cần bước tạo khóa từ mật khẩu
            if algorithm == 'Caesar':
                encrypted_text = CryptoUtils.caesar_cipher(text, 3, encrypt=True)
                encrypted_data = encrypted_text.encode('utf-8')

            elif algorithm == 'Vigenere':
                if len(password) < 1:
                    return False, "Password required for Vigenere cipher", {}
                encrypted_text = CryptoUtils.vigenere_cipher(text, password, encrypt=True)
                encrypted_data = encrypted_text.encode('utf-8')

            else:
                # Mật mã hiện đại cần muối ngẫu nhiên và cần tạo khóa từ mật khẩu
                salt = CryptoUtils.secure_random_bytes(32)
                key = CryptoUtils.derive_key_argon2(password, salt, 32)

                if algorithm == 'AES-GCM':
                    ciphertext, nonce, tag = CryptoUtils.encrypt_aes_gcm(data, key)
                    encrypted_data = salt + nonce + tag + ciphertext

                elif algorithm == '3DES':
                    ciphertext, iv = CryptoUtils.encrypt_3des(data, key)
                    encrypted_data = salt + iv + ciphertext

                elif algorithm == 'Blowfish':
                    ciphertext, iv = CryptoUtils.encrypt_blowfish(data, key)
                    encrypted_data = salt + iv + ciphertext

                elif algorithm == 'ChaCha20-Poly1305':
                    ciphertext, nonce, tag = CryptoUtils.encrypt_chacha20_poly1305(data, key)
                    encrypted_data = salt + nonce + tag + ciphertext

                else:
                    return False, f"Unsupported algorithm: {algorithm}", {}

                CryptoUtils.wipe_memory(key)

            end_time = time.perf_counter()
            elapsed_ms = (end_time - start_time) * 1000

            if output_encoding == 'base64':
                output = base64.b64encode(encrypted_data).decode('ascii')
            elif output_encoding == 'hex':
                output = encrypted_data.hex()
            else:
                output = encrypted_data.decode('latin-1')

            benchmark = {
                'time_ms': round(elapsed_ms, 4),
                'input_size': len(data),
                'output_size': len(encrypted_data),
                'expansion_ratio': round(len(encrypted_data) / len(data), 2)
            }

            return True, output, benchmark

        except Exception as e:
            return False, f"Encryption failed: {str(e)}", {}

    def decrypt_text(
        self,
        encrypted_text: str,
        password: str,
        algorithm: str,
        input_encoding: str = "base64"
    ) -> Tuple[bool, str]:
        try:
            # Xử lý riêng nhóm mật mã cổ điển
            if algorithm == 'Caesar':
                # Giải mã chuỗi đầu vào theo kiểu mã hóa đã chọn
                if input_encoding == 'base64':
                    encrypted_data = base64.b64decode(encrypted_text)
                    encrypted_text = encrypted_data.decode('utf-8')
                elif input_encoding == 'hex':
                    encrypted_data = bytes.fromhex(encrypted_text)
                    encrypted_text = encrypted_data.decode('utf-8')
                # Nếu là raw thì giữ nguyên chuỗi hiện tại

                decrypted_text = CryptoUtils.caesar_cipher(encrypted_text, 3, encrypt=False)
                return True, decrypted_text

            elif algorithm == 'Vigenere':
                if len(password) < 1:
                    return False, "Password required for Vigenere cipher"

                # Giải mã chuỗi đầu vào theo kiểu mã hóa đã chọn
                if input_encoding == 'base64':
                    encrypted_data = base64.b64decode(encrypted_text)
                    encrypted_text = encrypted_data.decode('utf-8')
                elif input_encoding == 'hex':
                    encrypted_data = bytes.fromhex(encrypted_text)
                    encrypted_text = encrypted_data.decode('utf-8')
                # Nếu là raw thì giữ nguyên chuỗi hiện tại

                decrypted_text = CryptoUtils.vigenere_cipher(encrypted_text, password, encrypt=False)
                return True, decrypted_text

            # Xử lý nhóm mật mã hiện đại
            if input_encoding == 'base64':
                encrypted_data = base64.b64decode(encrypted_text)
            elif input_encoding == 'hex':
                encrypted_data = bytes.fromhex(encrypted_text)
            else:
                encrypted_data = encrypted_text.encode('latin-1')

            salt = encrypted_data[:32]
            key = CryptoUtils.derive_key_argon2(password, salt, 32)

            if algorithm == 'AES-GCM':
                nonce = encrypted_data[32:44]
                tag = encrypted_data[44:60]
                ciphertext = encrypted_data[60:]
                plaintext = CryptoUtils.decrypt_aes_gcm(ciphertext, key, nonce, tag)

            elif algorithm == '3DES':
                iv = encrypted_data[32:40]
                ciphertext = encrypted_data[40:]
                plaintext = CryptoUtils.decrypt_3des(ciphertext, key, iv)

            elif algorithm == 'Blowfish':
                iv = encrypted_data[32:40]
                ciphertext = encrypted_data[40:]
                plaintext = CryptoUtils.decrypt_blowfish(ciphertext, key, iv)

            elif algorithm == 'ChaCha20-Poly1305':
                nonce = encrypted_data[32:44]
                tag = encrypted_data[44:60]
                ciphertext = encrypted_data[60:]
                plaintext = CryptoUtils.decrypt_chacha20_poly1305(ciphertext, key, nonce, tag)

            else:
                return False, f"Unsupported algorithm: {algorithm}"

            CryptoUtils.wipe_memory(key)
            return True, plaintext.decode('utf-8')

        except Exception as e:
            return False, f"Decryption failed: {str(e)}"

    def benchmark_algorithms(
        self,
        text: str,
        password: str,
        algorithms: list
    ) -> Dict[str, Dict[str, Any]]:
        results = {}

        for algo in algorithms:
            success, _, benchmark = self.encrypt_text(text, password, algo, "base64")
            if success:
                results[algo] = benchmark

        return results
