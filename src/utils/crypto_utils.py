import os
import secrets
import hashlib
from typing import Any, Dict, List, Tuple, Optional, Callable
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend
from Crypto.Cipher import DES3, Blowfish, ChaCha20_Poly1305
from Crypto.Util.Padding import pad, unpad
import argon2


class CryptoUtils:
    BLOCK_SIZE = 64 * 1024
    HEADER_MAGIC = b'PyHeader'
    FORMAT_VERSION = 2
    HEADER_SIZE = 52          
    SALT_LENGTH = 32
    KDF_PARAMS_LENGTH = 8

    # ID thuật toán mã hóa
    ALGORITHM_IDS = {
        'AES-256-GCM': 1,
        '3DES': 2,
        'Blowfish': 3,
        'ChaCha20-Poly1305': 4,
    }

    # Map để tra cứu tên thuật toán từ ID
    ID_TO_ALGORITHM = {v: k for k, v in ALGORITHM_IDS.items()}

    # ID KDF
    KDF_IDS = {
        'argon2': 1,
        'pbkdf2': 2,
    }

    # Map để tra cứu tên KDF từ ID
    ID_TO_KDF = {v: k for k, v in KDF_IDS.items()}

    # Tham số KDF mặc định
    ARGON2_DEFAULT_PARAMS = {
        'time_cost': 3,
        'memory_cost': 65536,  # 64 MB
        'parallelism': 4,
    }

    PBKDF2_DEFAULT_PARAMS = {
        'iterations': 600000,
    }

    # Hàm đóng gói header cho file mã hóa
    @staticmethod
    def pack_header(algorithm_id: int, kdf_id: int, salt: bytes,
                    kdf_params: dict, kdf_type: str) -> bytes:
        """ Tạo một header nhị phân cho tệp mã hóa, chứa thông tin về thuật toán, KDF và tham số.
            Cấu trúc header (tổng 52 bytes):
            - Magic header: 8 bytes (b'PyHeader')
            - Version: 1 byte (0x01)
            - Algorithm ID: 1 byte
            - KDF ID: 1 byte
            - Reserverd: 1 byte
            - Salt: 32 bytes
            - KDF Params: 8 bytes (cấu trúc phụ thuộc vào KDF)"""
        # Kiểm tra tính hợp lệ của tham số trước khi đóng gói
        if len(salt) != CryptoUtils.SALT_LENGTH:
            raise ValueError(f"Salt must be {CryptoUtils.SALT_LENGTH} bytes")
        if algorithm_id not in CryptoUtils.ID_TO_ALGORITHM:
            raise ValueError(f"Unknown algorithm ID: {algorithm_id}")
        if kdf_id not in CryptoUtils.ID_TO_KDF:
            raise ValueError(f"Unknown KDF ID: {kdf_id}")

        # Khởi tạo một mảng byte động để xây dựng header theo từng lớp
        header = bytearray()
        header += CryptoUtils.HEADER_MAGIC          
        header.append(CryptoUtils.FORMAT_VERSION)
        header.append(algorithm_id)
        header.append(kdf_id)
        header.append(0x00)          # vùng dự trữ
        header += salt

        if kdf_type == "argon2":
            # Sử dụng 'big' endian để đảm bảo tính thống nhất trên các kiến trúc CPU khác nhau
            header += kdf_params['time_cost'].to_bytes(2, 'big')
            header += kdf_params['memory_cost'].to_bytes(4, 'big')
            header += kdf_params['parallelism'].to_bytes(2, 'big')
        else:  # pbkdf2
            header += kdf_params['iterations'].to_bytes(4, 'big')
            header += b'\x00\x00\x00\x00' # Thêm 4 bytes rỗng cho đủ cấu trúc 52 bytes

        # Đảm bảo header có đúng kích thước đã định
        assert len(header) == CryptoUtils.HEADER_SIZE
        return bytes(header) # Trả về đối tượng bytes không thể thay đổi để đảm bảo tính toàn vẹn của header

    @staticmethod
    def parse_header(data: bytes) -> dict:
        """ Phân tích một header nhị phân đã đọc từ tệp mã hóa và trích xuất thông tin về thuật toán, KDF và tham số.
            Trả về một dict chứa các trường: version, algorithm, kdf_type, salt, kdf_params."""
        # Kiểm tra tính hợp lệ của header trước khi phân tích
        if len(data) < CryptoUtils.HEADER_SIZE:
            raise ValueError(
                f"Encrypted file header is too short "
                f"({len(data)} bytes, need {CryptoUtils.HEADER_SIZE})"
            )
        # Kiểm tra magic header
        magic = data[0:8]
        if magic != CryptoUtils.HEADER_MAGIC:
            raise ValueError(
                f"Not a PySec file (bad magic: {magic!r})"
            )
        # Kiểm tra phiên bản định dạng
        version = data[8]
        if version != CryptoUtils.FORMAT_VERSION:
            raise ValueError(
                f"Unsupported format version {version} "
                f"(expected {CryptoUtils.FORMAT_VERSION})"
            )
        # Kiểm tra ID thuật toán
        algorithm_id = data[9]
        algorithm = CryptoUtils.ID_TO_ALGORITHM.get(algorithm_id)
        if algorithm is None:
            raise ValueError(f"Unknown algorithm ID {algorithm_id} in header")
        # Kiểm tra ID KDF
        kdf_id = data[10]
        kdf_type = CryptoUtils.ID_TO_KDF.get(kdf_id)
        if kdf_type is None:
            raise ValueError(f"Unknown KDF ID {kdf_id} in header")
        # Kiểm tra salt và tham số KDF
        salt = data[12:44]
        kdf_params_raw = data[44:52]

        if kdf_type == "argon2":
            kdf_params = {
                'time_cost': int.from_bytes(kdf_params_raw[0:2], 'big'),
                'memory_cost': int.from_bytes(kdf_params_raw[2:6], 'big'),
                'parallelism': int.from_bytes(kdf_params_raw[6:8], 'big'),
            }
            # Kiểm tra tính hợp lệ của tham số Argon2
            if kdf_params['time_cost'] == 0 or kdf_params['memory_cost'] == 0:
                raise ValueError("Invalid Argon2 parameters in header (zero value)")
        else:  # pbkdf2
            kdf_params = {
                'iterations': int.from_bytes(kdf_params_raw[0:4], 'big'),
            }
            # Kiểm tra tính hợp lệ của tham số PBKDF2
            if kdf_params['iterations'] == 0:
                raise ValueError("Invalid PBKDF2 parameters in header (zero iterations)")

        return {
            'version': version,
            'algorithm': algorithm,
            'kdf_type': kdf_type,
            'salt': salt,
            'kdf_params': kdf_params,
        }

    @staticmethod
    def secure_random_bytes(length: int) -> bytes:
        return secrets.token_bytes(length)

    @staticmethod
    def derive_key_pbkdf2(password: str, salt: bytes, key_length: int = 32, iterations: int = 600000) -> bytes:
        """ Tạo khóa từ mật khẩu bằng PBKDF2 với HMAC-SHA256. 
            Arg:
                password: Chuỗi mật khẩu gốc.
                salt: Dữ liệu salt.
                key_length: Độ dài của khóa cần tạo.
                iterations: Số lần lặp của PBKDF2.
            Trả về:
                Khóa được tạo từ mật khẩu và salt.
        """
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=key_length,
            salt=salt,
            iterations=iterations,
            backend=default_backend()
        )
        # Mã hóa mật khẩu sang UTF-8 trước khi thực hiện băm
        return kdf.derive(password.encode('utf-8'))

    @staticmethod
    def derive_key_argon2(password: str, salt: bytes, key_length: int = 32,
                         time_cost: int = 3, memory_cost: int = 65536, parallelism: int = 4) -> bytes:
        """ Tạo khóa từ mật khẩu bằng Argon2id.
            Arg:
                password: Chuỗi mật khẩu gốc.
                salt: Dữ liệu salt.
                key_length: Độ dài của khóa cần tạo.
                time_cost: Chi phí thời gian của Argon2.
                memory_cost: Chi phí bộ nhớ của Argon2.
                parallelism: Mức độ song song của Argon2.
            Trả về:
                Khóa được tạo từ mật khẩu và salt.
        """
        hash_result = argon2.low_level.hash_secret_raw(
            secret=password.encode('utf-8'),
            salt=salt,
            time_cost=time_cost,
            memory_cost=memory_cost,
            parallelism=parallelism,
            hash_len=key_length,
            type=argon2.low_level.Type.ID
        )
        return hash_result

    @staticmethod
    def wipe_memory(data: bytes) -> None:
        """ Xóa dữ liệu khỏi bộ nhớ bằng cách ghi đè bằng byte 0."""
        if isinstance(data, bytes):
            try:
                import ctypes
                location = id(data) + 20
                size = len(data)
                ctypes.memset(location, 0, size)
            except (AttributeError, OSError, ValueError):
                pass
    
    @staticmethod
    def encrypt_aes_gcm(data: bytes, key: bytes) -> Tuple[bytes, bytes, bytes]:
        """Mã hóa dữ liệu trong bộ nhớ bằng AES-256-GCM.
           Arg:
               data: Dữ liệu cần mã hóa.
               key: Khóa mã hóa.
           Trả về:
               Tuple chứa ciphertext, nonce và tag.
        """
        nonce = CryptoUtils.secure_random_bytes(12)
        cipher = Cipher(
            algorithms.AES(key),
            modes.GCM(nonce),
            backend=default_backend()
        )
        encryptor = cipher.encryptor()  # Tạo đối tượng mã hóa từ cipher đã cấu hình
        # Gọi update() để mã hóa dữ liệu và finalize() để hoàn tất quá trình mã hóa, đồng thời lấy tag xác thực
        ciphertext = encryptor.update(data) + encryptor.finalize() 
        return ciphertext, nonce, encryptor.tag

    @staticmethod
    def decrypt_aes_gcm(ciphertext: bytes, key: bytes, nonce: bytes, tag: bytes) -> bytes:
        """Giải mã dữ liệu trong bộ nhớ bằng AES-256-GCM.
           Arg:
               ciphertext: Dữ liệu đã mã hóa.
               key: Khóa giải mã.
               nonce: Giá trị nonce.
               tag: Giá trị tag.
           Trả về:
               Dữ liệu đã giải mã.
        """
        cipher = Cipher(
            algorithms.AES(key),
            modes.GCM(nonce, tag),
            backend=default_backend()
        )
        decryptor = cipher.decryptor()
        return decryptor.update(ciphertext) + decryptor.finalize()
    
    @staticmethod
    def encrypt_3des(data: bytes, key: bytes) -> Tuple[bytes, bytes]:
        """ Mã hóa dữ liệu trong bộ nhớ bằng 3DES (Triple DES).
            Arg:
                data: Dữ liệu cần mã hóa.
                key: Khóa mã hóa.
            Trả về:
                Tuple chứa ciphertext và iv.
        """
        # 3DES yêu cầu khóa có độ dài 16 hoặc 24 bytes. Nếu khóa dài hơn thì cắt bớt, nếu ngắn hơn thì điền thêm byte 0 cho đủ.
        key = key[:24]
        if len(key) < 24:
            key = key.ljust(24, b'\0')
        iv = CryptoUtils.secure_random_bytes(8)
        cipher = DES3.new(key, DES3.MODE_CBC, iv)
        # Thêm padding để đảm bảo dữ liệu có độ dài là bội số của 8 bytes
        padded_data = pad(data, DES3.block_size)
        ciphertext = cipher.encrypt(padded_data) #
        return ciphertext, iv

    @staticmethod
    def decrypt_3des(ciphertext: bytes, key: bytes, iv: bytes) -> bytes:
        """ Giải mã dữ liệu trong bộ nhớ bằng 3DES (Triple DES).
            Arg:
                ciphertext: Dữ liệu đã mã hóa.
                key: Khóa giải mã.
                iv: Giá trị initialization vector.
            Trả về:
                Dữ liệu đã giải mã.
        """
        key = key[:24]
        if len(key) < 24:
            key = key.ljust(24, b'\0')
        cipher = DES3.new(key, DES3.MODE_CBC, iv)
        padded_data = cipher.decrypt(ciphertext)
        return unpad(padded_data, DES3.block_size)

    @staticmethod
    def encrypt_blowfish(data: bytes, key: bytes) -> Tuple[bytes, bytes]:
        """ Mã hóa dữ liệu trong bộ nhớ bằng Blowfish.
            Arg:
                data: Dữ liệu cần mã hóa.
                key: Khóa mã hóa.
            Trả về:
                Tuple chứa ciphertext và iv.
        """
        key = key[:56]
        iv = CryptoUtils.secure_random_bytes(8)
        cipher = Blowfish.new(key, Blowfish.MODE_CBC, iv)
        padded_data = pad(data, Blowfish.block_size)
        ciphertext = cipher.encrypt(padded_data)
        return ciphertext, iv

    @staticmethod
    def decrypt_blowfish(ciphertext: bytes, key: bytes, iv: bytes) -> bytes:
        """ Giải mã dữ liệu trong bộ nhớ bằng Blowfish.
            Arg:
                ciphertext: Dữ liệu đã mã hóa.
                key: Khóa giải mã.
                iv: Giá trị initialization vector.
            Trả về:
                Dữ liệu đã giải mã.
        """
        key = key[:56]
        cipher = Blowfish.new(key, Blowfish.MODE_CBC, iv)
        padded_data = cipher.decrypt(ciphertext)
        return unpad(padded_data, Blowfish.block_size)

    @staticmethod
    def encrypt_chacha20_poly1305(data: bytes, key: bytes) -> Tuple[bytes, bytes, bytes]:
        """Mã hóa dữ liệu trong bộ nhớ bằng ChaCha20-Poly1305.
           Arg:
               data: Dữ liệu cần mã hóa.
               key: Khóa mã hóa.
           Trả về:
               Tuple chứa ciphertext, nonce và tag.
        """
        key = key[:32]
        cipher = ChaCha20_Poly1305.new(key=key)
        ciphertext, tag = cipher.encrypt_and_digest(data)
        return ciphertext, cipher.nonce, tag

    @staticmethod
    def decrypt_chacha20_poly1305(ciphertext: bytes, key: bytes, nonce: bytes, tag: bytes) -> bytes:
        """Giải mã dữ liệu trong bộ nhớ bằng ChaCha20-Poly1305.
           Arg:
               ciphertext: Dữ liệu đã mã hóa.
               key: Khóa giải mã.
               nonce: Giá trị nonce.
               tag: Giá trị tag.
           Trả về:
               Dữ liệu đã giải mã.
        """
        key = key[:32]
        cipher = ChaCha20_Poly1305.new(key=key, nonce=nonce)
        return cipher.decrypt_and_verify(ciphertext, tag)

    DES3_BLOCK_SIZE = DES3.block_size      # 8 bytes
    BLOWFISH_BLOCK_SIZE = Blowfish.block_size  # 8 bytes

    @staticmethod
    def create_aes_gcm_encryptor(key: bytes) -> Tuple:
        """ Tạo encryptor AES-256-GCM cho mã hóa theo dòng (streaming).
            Arg:
                key: Khóa mã hóa AES 256-bit.
            Trả về:
                Tuple (encryptor, nonce) - đối tượng encryptor có phương thức update()/finalize() và nonce 12 byte."""
        nonce = CryptoUtils.secure_random_bytes(12)
        cipher = Cipher(
            algorithms.AES(key),
            modes.GCM(nonce),
            backend=default_backend()
        )
        return cipher.encryptor(), nonce

    @staticmethod
    def create_aes_gcm_decryptor(key: bytes, nonce: bytes, tag: bytes):
        """ Tạo decryptor AES-256-GCM cho giải mã theo dòng (streaming).
            Arg:
                key: Khóa giải mã AES 256-bit.
                nonce: Giá trị nonce 12 byte.
                tag: Giá trị tag xác thực 16 byte.
            Trả về:
                Đối tượng decryptor có phương thức update()/finalize()."""
        cipher = Cipher(
            algorithms.AES(key),
            modes.GCM(nonce, tag),
            backend=default_backend()
        )
        return cipher.decryptor()

    @staticmethod
    def create_3des_cipher(key: bytes, iv: bytes = None) -> Tuple:
        """ Tạo cipher 3DES CBC cho mã hóa/giải mã theo dòng (streaming).
            Arg:
                key: Khóa mã hóa, sẽ được cắt/đệm cho đủ 24 byte.
                iv: Vector khởi tạo 8 byte. Nếu None sẽ tạo ngẫu nhiên.
            Trả về:
                Tuple (cipher, iv) - đối tượng cipher có phương thức encrypt()/decrypt() và IV."""
        key = key[:24]
        if len(key) < 24:
            key = key.ljust(24, b'\0')
        if iv is None:
            iv = CryptoUtils.secure_random_bytes(8)
        cipher = DES3.new(key, DES3.MODE_CBC, iv)
        return cipher, iv

    @staticmethod
    def create_blowfish_cipher(key: bytes, iv: bytes = None) -> Tuple:
        """ Tạo cipher Blowfish CBC cho mã hóa/giải mã theo dòng (streaming).
            Arg:
                key: Khóa mã hóa, tối đa 56 byte.
                iv: Vector khởi tạo 8 byte. Nếu None sẽ tạo ngẫu nhiên.
            Trả về:
                Tuple (cipher, iv) - đối tượng cipher có phương thức encrypt()/decrypt() và IV."""
        key = key[:56]
        if iv is None:
            iv = CryptoUtils.secure_random_bytes(8)
        cipher = Blowfish.new(key, Blowfish.MODE_CBC, iv)
        return cipher, iv

    @staticmethod
    def create_chacha20_encryptor(key: bytes) -> Any:
        """ Tạo cipher ChaCha20-Poly1305 cho mã hóa theo dòng (streaming).
            Arg:
                key: Khóa mã hóa 32 byte.
            Trả về:
                Đối tượng cipher có phương thức encrypt()/digest() và thuộc tính nonce."""
        key = key[:32]
        return ChaCha20_Poly1305.new(key=key)

    @staticmethod
    def create_chacha20_decryptor(key: bytes, nonce: bytes) -> Any:
        """ Tạo cipher ChaCha20-Poly1305 cho giải mã theo dòng (streaming).
            Arg:
                key: Khóa giải mã 32 byte.
                nonce: Giá trị nonce 12 byte.
            Trả về:
                Đối tượng cipher có phương thức decrypt()/verify()."""
        key = key[:32]
        return ChaCha20_Poly1305.new(key=key, nonce=nonce)

    @staticmethod
    def pad_data(data: bytes, block_size: int) -> bytes:
        """ Thêm byte đệm (padding) cho dữ liệu theo chuẩn PKCS7.
            Arg:
                data: Dữ liệu cần thêm padding.
                block_size: Kích thước khối của thuật toán mã hóa.
            Trả về:
                Dữ liệu đã được thêm padding."""
        return pad(data, block_size)

    @staticmethod
    def unpad_data(data: bytes, block_size: int) -> bytes:
        """ Loại bỏ byte đệm (padding) khỏi dữ liệu theo chuẩn PKCS7.
            Arg:
                data: Dữ liệu cần loại bỏ padding.
                block_size: Kích thước khối của thuật toán mã hóa.
            Trả về:
                Dữ liệu đã loại bỏ padding."""
        return unpad(data, block_size)

    @staticmethod
    def compute_file_hash(
        file_path: str,
        algorithm: str = 'sha256',
        progress_callback: Optional[Callable[[int, int], None]] = None
    ) -> str:
        """
        Tính giá trị băm của một tệp bằng cách đọc từng khối nhỏ.

        Tham số:
            file_path: Đường dẫn tới tệp cần tính giá trị băm.
            algorithm: Thuật toán băm, gồm 'sha256', 'sha3-256' hoặc 'blake2b'.
            progress_callback: Hàm nhận vào số byte đã xử lý và tổng số byte nếu cần hiển thị tiến trình.

        Kết quả trả về:
            Chuỗi giá trị băm ở dạng chữ hệ mười sáu.
        """
        if algorithm == 'sha256':
            hasher = hashlib.sha256()
        elif algorithm == 'sha3-256':
            hasher = hashlib.sha3_256()
        elif algorithm == 'blake2b':
            hasher = hashlib.blake2b()
        else:
            raise ValueError(f"Unsupported hash algorithm: {algorithm}")

        file_size = os.path.getsize(file_path)
        bytes_processed = 0
        chunk_size = CryptoUtils.BLOCK_SIZE

        with open(file_path, 'rb') as f:
            while True:
                chunk = f.read(chunk_size)
                if not chunk:
                    break
                hasher.update(chunk)
                bytes_processed += len(chunk)

                if progress_callback:
                    progress_callback(bytes_processed, file_size)

        return hasher.hexdigest()

    # ── Các hàm hỗ trợ cho tệp giá trị băm đi kèm ─────────────────────────

    # Ghép tên thuật toán với phần đuôi của tệp giá trị băm đi kèm
    HASH_EXTENSIONS = {
        'sha256': '.sha256',
        'sha3-256': '.sha3-256',
        'blake2b': '.blake2b',
    }

    @staticmethod
    def export_checksum(file_path: str, algorithm: str = 'sha256',
                        progress_callback: Optional[Callable[[int, int], None]] = None) -> str:
        """
        Tính giá trị băm của tệp rồi lưu vào một tệp đi kèm có phần đuôi tương ứng với thuật toán.
        Tham số:
            file_path: Đường dẫn tới tệp cần tính giá trị băm.
            algorithm: Thuật toán băm, gồm 'sha256', 'sha3-256' hoặc 'blake2b'.
            progress_callback: Hàm nhận vào số byte đã xử lý và tổng số byte nếu cần hiển thị tiến trình.
        Kết quả trả về:
            Đường dẫn tới tệp giá trị băm đi kèm vừa được tạo.
        Báo lỗi:
            FileNotFoundError nếu không tìm thấy tệp gốc.
        """
        if not os.path.isfile(file_path):
            raise FileNotFoundError(f"File not found: {file_path}")

        ext = CryptoUtils.HASH_EXTENSIONS.get(algorithm)
        if ext is None:
            raise ValueError(f"Unsupported hash algorithm: {algorithm}")

        hex_digest = CryptoUtils.compute_file_hash(file_path, algorithm, progress_callback)
        basename = os.path.basename(file_path)
        sidecar_path = file_path + ext

        with open(sidecar_path, 'w', encoding='utf-8') as f:
            f.write(f"{hex_digest}  {basename}\n")

        return sidecar_path

    @staticmethod
    def load_checksum(sidecar_path: str) -> Tuple[str, str]:
        """
        Đọc tệp giá trị băm đi kèm rồi trả về giá trị băm đã lưu và tên tệp.

        Nội dung mong đợi có dạng: ``<gia_tri_bam>  <ten_tap_tin>``

        Tham số:
            sidecar_path: Đường dẫn tới tệp đi kèm.

        Kết quả trả về:
            Bộ gồm hai phần: giá trị băm và tên tệp.

        Báo lỗi:
            FileNotFoundError nếu không tìm thấy tệp đi kèm.
            ValueError nếu nội dung của tệp bị sai định dạng.
        """
        if not os.path.isfile(sidecar_path):
            raise FileNotFoundError(f"Sidecar file not found: {sidecar_path}")

        with open(sidecar_path, 'r', encoding='utf-8') as f:
            line = f.readline().strip()

        if '  ' not in line:
            raise ValueError("Malformed checksum file: expected '<hash>  <filename>'")

        hex_digest, filename = line.split('  ', 1)
        return hex_digest.strip(), filename.strip()

    @staticmethod
    def detect_algorithm_from_sidecar(sidecar_path: str) -> Optional[str]:
        """
        Đoán thuật toán băm dựa vào phần đuôi của tệp đi kèm.

        Kết quả trả về:
            Tên thuật toán như 'sha256', hoặc *None* nếu không nhận ra.
        """
        for algo, ext in CryptoUtils.HASH_EXTENSIONS.items():
            if sidecar_path.endswith(ext):
                return algo
        return None

    @staticmethod
    def verify_checksum(file_path: str, sidecar_path: str,
                        algorithm: Optional[str] = None,
                        progress_callback: Optional[Callable[[int, int], None]] = None) -> bool:
        """
        Tính lại giá trị băm của tệp rồi so sánh với giá trị đã lưu trong tệp đi kèm.

        Tham số:
            file_path: Đường dẫn tới tệp cần kiểm tra.
            sidecar_path: Đường dẫn tới tệp giá trị băm đi kèm.
            algorithm: Thuật toán băm. Nếu để *None* thì tự đoán từ phần đuôi tệp.
            progress_callback: Hàm nhận số byte đã xử lý và tổng số byte nếu cần.

        Kết quả trả về:
            True nếu giá trị băm vừa tính trùng với giá trị đã lưu.

        Báo lỗi:
            ValueError nếu không xác định được thuật toán băm.
        """
        if algorithm is None:
            algorithm = CryptoUtils.detect_algorithm_from_sidecar(sidecar_path)
        if algorithm is None:
            raise ValueError("Cannot determine algorithm from sidecar extension")

        stored_hash, _ = CryptoUtils.load_checksum(sidecar_path)
        current_hash = CryptoUtils.compute_file_hash(file_path, algorithm, progress_callback)
        return current_hash.lower() == stored_hash.lower()

    # ── Các hàm hỗ trợ cho tệp danh sách giá trị băm ─────────────────────────

    @staticmethod
    def create_manifest(file_paths: list, algorithm: str = 'sha256',
                        manifest_path: Optional[str] = None,
                        progress_callback: Optional[Callable[[int, int], None]] = None) -> str:
        """
        Tạo một tệp danh sách chứa giá trị băm của nhiều tệp khác nhau.

        Mỗi dòng có dạng: ``<gia_tri_bam>  <ten_tap_tin>``

        Tham số:
            file_paths: Danh sách đường dẫn các tệp cần đưa vào danh sách.
            algorithm: Thuật toán băm cần dùng.
            manifest_path: Nơi ghi tệp danh sách. Nếu bỏ trống thì tự tạo trong thư mục của tệp đầu tiên.
            progress_callback: Hàm nhận số byte đã xử lý và tổng số byte nếu cần.

        Kết quả trả về:
            Đường dẫn tới tệp danh sách vừa được tạo.
        """
        ext = CryptoUtils.HASH_EXTENSIONS.get(algorithm)
        if ext is None:
            raise ValueError(f"Unsupported hash algorithm: {algorithm}")

        if manifest_path is None:
            base_dir = os.path.dirname(file_paths[0]) if file_paths else '.'
            manifest_path = os.path.join(base_dir, f"manifest{ext}")

        lines: List[str] = []
        for fp in file_paths:
            if not os.path.isfile(fp):
                raise FileNotFoundError(f"File not found: {fp}")
            digest = CryptoUtils.compute_file_hash(fp, algorithm, progress_callback)
            lines.append(f"{digest}  {os.path.basename(fp)}")

        with open(manifest_path, 'w', encoding='utf-8') as f:
            f.write('\n'.join(lines) + '\n')

        return manifest_path

    @staticmethod
    def verify_manifest(manifest_path: str, base_dir: Optional[str] = None,
                        algorithm: Optional[str] = None,
                        progress_callback: Optional[Callable[[int, int], None]] = None) -> list:
        """
        Kiểm tra từng mục trong tệp danh sách giá trị băm.

        Tham số:
            manifest_path: Đường dẫn tới tệp danh sách.
            base_dir: Thư mục chứa các tệp được liệt kê. Nếu bỏ trống thì dùng thư mục của tệp danh sách.
            algorithm: Thuật toán băm. Nếu để *None* thì tự đoán từ phần đuôi tệp.
            progress_callback: Hàm nhận số byte đã xử lý và tổng số byte nếu cần.

        Kết quả trả về:
            Danh sách các từ điển, mỗi mục cho biết tên tệp, giá trị mong đợi, giá trị thật và kết quả đúng sai.
        """
        if algorithm is None:
            algorithm = CryptoUtils.detect_algorithm_from_sidecar(manifest_path)
        if algorithm is None:
            raise ValueError("Cannot determine algorithm from manifest extension")

        if base_dir is None:
            base_dir = os.path.dirname(manifest_path) or '.'

        results: List[Dict] = []
        with open(manifest_path, 'r', encoding='utf-8') as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                if '  ' not in line:
                    continue
                expected_hash, filename = line.split('  ', 1)
                file_path = os.path.join(base_dir, filename)
                if not os.path.isfile(file_path):
                    results.append({
                        'file': filename,
                        'expected': expected_hash,
                        'actual': None,
                        'match': False,
                    })
                    continue
                actual_hash = CryptoUtils.compute_file_hash(
                    file_path, algorithm, progress_callback,
                )
                results.append({
                    'file': filename,
                    'expected': expected_hash,
                    'actual': actual_hash,
                    'match': actual_hash.lower() == expected_hash.lower(),
                })

        return results

    @staticmethod
    def caesar_cipher(text: str, shift: int, encrypt: bool = True) -> str:
        """
        Mã hóa hoặc giải mã bằng kiểu Caesar.

        GIỚI HẠN: Hàm này chỉ hoạt động đúng với chữ cái tiếng Anh dạng ASCII từ A đến Z và a đến z.
        Những ký tự ngoài nhóm này như tiếng Việt có dấu, chữ Trung Quốc hoặc biểu tượng sẽ không được xử lý đúng.
        Với văn bản nhiều ngôn ngữ, nên dùng các thuật toán hiện đại.

        Tham số:
            text: Chuỗi đầu vào, tốt nhất chỉ gồm chữ cái tiếng Anh dạng ASCII.
            shift: Số bước dịch chuyển ký tự.
            encrypt: True là mã hóa, False là giải mã.

        Kết quả trả về:
            Chuỗi sau khi đã mã hóa hoặc giải mã.
        """
        result = []
        if not encrypt:
            shift = -shift
        for char in text:
            if char.isalpha() and ord(char) < 128:  # Chỉ xử lý chữ cái tiếng Anh dạng ASCII
                ascii_offset = 65 if char.isupper() else 97
                shifted = (ord(char) - ascii_offset + shift) % 26
                result.append(chr(shifted + ascii_offset))
            else:
                result.append(char)
        return ''.join(result)

    @staticmethod
    def vigenere_cipher(text: str, key: str, encrypt: bool = True) -> str:
        """
        Mã hóa hoặc giải mã bằng kiểu Vigenere.

        GIỚI HẠN: Hàm này chỉ hoạt động đúng với chữ cái tiếng Anh dạng ASCII từ A đến Z và a đến z.
        Ký tự ngoài nhóm này như tiếng Việt có dấu, chữ Trung Quốc hoặc biểu tượng sẽ không được xử lý đúng.
        Với văn bản nhiều ngôn ngữ, nên dùng các thuật toán hiện đại.

        Tham số:
            text: Chuỗi đầu vào, tốt nhất chỉ gồm chữ cái tiếng Anh dạng ASCII.
            key: Khóa dùng để mã hóa hoặc giải mã.
            encrypt: True là mã hóa, False là giải mã.

        Kết quả trả về:
            Chuỗi sau khi đã mã hóa hoặc giải mã.
        """
        result = []
        key = key.upper()
        key_length = len(key)
        key_index = 0

        for char in text:
            if char.isalpha() and ord(char) < 128:  # Chỉ xử lý chữ cái tiếng Anh dạng ASCII
                ascii_offset = 65 if char.isupper() else 97
                key_shift = ord(key[key_index % key_length]) - 65
                if not encrypt:
                    key_shift = -key_shift
                shifted = (ord(char) - ascii_offset + key_shift) % 26
                result.append(chr(shifted + ascii_offset))
                key_index += 1
            else:
                result.append(char)

        return ''.join(result)