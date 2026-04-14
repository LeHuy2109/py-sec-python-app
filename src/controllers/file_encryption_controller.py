import os
import time
import asyncio
from typing import Callable, Optional, Tuple, Any
from concurrent.futures import ThreadPoolExecutor
from ..utils.crypto_utils import CryptoUtils
from ..utils.task_coordinator import CancellationToken

class FileEncryptionController:

    def __init__(self):
        self.executor = ThreadPoolExecutor(max_workers=4)

    # Hàm cập nhật tiến độ mã hóa/giải mã
    def _update_progress(
        self, 
        progress_callback: Optional[Callable[[int, str], None]],
        bytes_processed: int, 
        total_size: int, 
        start_time: float
    ) -> None:
        """ Cập nhật tiến độ mã hóa/giải mã và ước tính thời gian còn lại.
            Arg:
                progress_callback: Hàm callback để cập nhật tiến độ.
                bytes_processed: Số byte đã xử lý.
                total_size: Tổng kích thước file.
                start_time: Thời gian bắt đầu xử lý.
            Trả về:
                None. Gọi callback để cập nhật giao diện người dùng với tiến độ và ước tính thời gian còn lại."""
        # Cập nhật tiến độ mã hóa/giải mã và ước tính thời gian còn lại
        if not progress_callback or total_size <= 0:
            return
        # Tính toán phần trăm đã hoàn thành và thời gian đã trôi qua để ước tính thời gian còn lại
        elapsed = time.time() - start_time
        progress = int((bytes_processed / total_size) * 100)
        
        # Tính toán tốc độ xử lý và ước tính thời gian còn lại, xử lý trường hợp elapsed = 0 để tránh chia cho 0
        if bytes_processed > 0 and elapsed > 0:
            bytes_per_sec = bytes_processed / elapsed
            remaining_bytes = total_size - bytes_processed
            eta_seconds = remaining_bytes / bytes_per_sec
            eta = f"{int(eta_seconds)}s"
        else:
            eta = "Calculating..."
        # Gọi callback để cập nhật giao diện người dùng với tiến độ và ước tính thời gian còn lại
        progress_callback(progress, eta)
    # Hàm kiểm tra yêu cầu hủy bỏ trong quá trình mã hóa
    def _check_cancellation_encrypt(
        self, 
        cancel_token: Optional[CancellationToken],
        key: bytes, 
        output_path: str
    ) -> Optional[Tuple[bool, str]]:
        """ Kiểm tra yêu cầu hủy bỏ trong quá trình mã hóa. Nếu có yêu cầu hủy, wipe memory của khóa và xóa file đầu ra nếu đã được tạo.
            Arg:
                cancel_token: Token để kiểm tra yêu cầu hủy bỏ.
                key: Khóa mã hóa đang được sử dụng, sẽ được wipe nếu có yêu cầu hủy bỏ.
                output_path: Đường dẫn file đầu ra, sẽ được xóa nếu có yêu cầu hủy bỏ và file đã được tạo.
            Trả về:
                Tuple chứa kết quả hủy bỏ và thông báo lỗi, hoặc None nếu không có yêu cầu hủy bỏ."""
        # Kiểm tra yêu cầu hủy bỏ trong quá trình mã hóa.
        if not (cancel_token and cancel_token.is_cancelled()):
            return None
        # Nếu có yêu cầu hủy bỏ, wipe memory của khóa  
        CryptoUtils.wipe_memory(key)
        # Xóa file đang ghi dở nếu người dùng hủy
        try:
            if os.path.exists(output_path):
                os.remove(output_path)
        except Exception:
            pass
        return False, "Operation cancelled by user"
    # Hàm kiểm tra yêu cầu hủy bỏ trong quá trình giải mã
    def _check_cancellation_decrypt(
        self, 
        cancel_token: Optional[CancellationToken], 
        key: bytes, 
        temp_output_path: str,
        session_key: Optional[bytes] = None
    ) -> Optional[Tuple[bool, str]]:
        """ Kiểm tra yêu cầu hủy bỏ trong quá trình giải mã. Nếu có yêu cầu hủy, wipe memory của khóa và xóa file tạm nếu đã được tạo.
            Arg:
                cancel_token: Token để kiểm tra yêu cầu hủy bỏ.
                key: Khóa giải mã đang được sử dụng, sẽ được wipe nếu có yêu cầu hủy bỏ.
                temp_output_path: Đường dẫn file tạm, sẽ được xóa nếu có yêu cầu hủy bỏ và file đã được tạo.
                session_key: Khóa phiên, sẽ được wipe nếu có yêu cầu hủy bỏ.
            Trả về:
                Tuple chứa kết quả hủy bỏ và thông báo lỗi, hoặc None nếu không có yêu cầu hủy bỏ."""
        # Nếu không có yêu cầu hủy bỏ, trả về None để tiếp tục quá trình giải mã
        if not (cancel_token and cancel_token.is_cancelled()):
            return None
        # Nếu có yêu cầu hủy bỏ, wipe memory của khóa    
        CryptoUtils.wipe_memory(key)
        # Wipe memory của khóa phiên
        if session_key:
            CryptoUtils.wipe_memory(session_key)
        # Xóa file tạm nếu đã được tạo
        try:
            if os.path.exists(temp_output_path):
                os.remove(temp_output_path)
        except Exception:
            pass
        return False, "Operation cancelled by user"
    # Generator để đọc file theo chunk
    def _chunk_generator(
        self, 
        fin: Any, 
        bytes_to_read: int, 
        chunk_size: int, 
        start_time: float, 
        progress_callback: Optional[Callable[[int, str], None]], 
        cancel_checker: Callable[[], Optional[Tuple[bool, str]]],
        total_size_for_progress: int
    ):
        """ Generator để đọc file theo chunk, kiểm tra yêu cầu hủy bỏ và cập nhật tiến độ trong quá trình mã hóa/giải mã.
            Arg:
                fin: File object đã được mở để đọc.
                bytes_to_read: Tổng số byte cần đọc từ file (có thể là kích thước file hoặc phần dữ liệu còn lại).
                chunk_size: Kích thước mỗi chunk cần đọc.
                start_time: Thời gian bắt đầu xử lý.
                progress_callback: Hàm callback để cập nhật tiến độ.
                cancel_checker: Hàm kiểm tra yêu cầu hủy bỏ.
                total_size_for_progress: Tổng kích thước file để tính tiến độ.
            Yield:
                Tuple chứa chunk dữ liệu đã đọc, cờ is_cancelled và cờ is_last_chunk.
                Nếu cancel_checker trả về kết quả hủy bỏ, yield kết quả đó với is_cancelled=True để dừng quá trình."""
        # Generator để đọc file theo chunk, kiểm tra yêu cầu hủy bỏ và cập nhật tiến độ trong quá trình mã hóa/giải mã
        bytes_processed = 0
        remaining = bytes_to_read

        while remaining > 0:    
            cancel_result = cancel_checker()
            if cancel_result:
                yield cancel_result, True, False
                return

            # Đọc một chunk dữ liệu từ file đầu vào, đảm bảo không đọc quá số byte 
            to_read = min(chunk_size, remaining)
            chunk = fin.read(to_read)
            if not chunk:
                break

            remaining -= len(chunk)
            bytes_processed += len(chunk)
            is_last_chunk = (remaining == 0)

            yield chunk, False, is_last_chunk

            # Cập nhật tiến độ sau khi xử lý mỗi chunk
            self._update_progress(progress_callback, bytes_processed, total_size_for_progress, start_time)
    # Hàm mã hóa file bất đồng bộ, chạy trong executor để tránh chặn event loop chính của ứng dụng
    async def encrypt_file_async(
        self, 
        input_path: str, 
        output_path: str, 
        password: str,
        algorithm: str, 
        progress_callback: Optional[Callable[[int, str], None]] = None,
        kdf_type: str = "argon2", 
        cancel_token: Optional[CancellationToken] = None
    ) -> Tuple[bool, str]:
        """ Mã hóa file với các thuật toán được hỗ trợ, sử dụng KDF để dẫn xuất khóa từ mật khẩu, và hỗ trợ hủy bỏ tác vụ cùng với cập nhật tiến độ.
            Arg:
                input_path: Đường dẫn file cần mã hóa.
                output_path: Đường dẫn file đầu ra.
                password: Mật khẩu để dẫn xuất khóa.
                algorithm: Thuật toán mã hóa.
                progress_callback: Hàm callback để cập nhật tiến độ.
                kdf_type: Loại KDF để dẫn xuất khóa.
                cancel_token: Token để hủy bỏ tác vụ.
            Trả về:
                Tuple[bool, str]: (True, "Success") nếu mã hóa thành công, (False, "Error message") nếu có lỗi."""
        loop = asyncio.get_event_loop()
        return await loop.run_in_executor(
            self.executor,
            self._encrypt_file,
            input_path, output_path, password, algorithm, progress_callback, kdf_type, cancel_token
        )
    # Hàm mã hóa file
    def _encrypt_file(
        self,
        input_path: str,
        output_path: str,
        password: str,
        algorithm: str,
        progress_callback: Optional[Callable[[int, str], None]] = None,
        kdf_type: str = "argon2",
        cancel_token: Optional[CancellationToken] = None
    ) -> Tuple[bool, str]: 
        """ Mã hóa file với các thuật toán được hỗ trợ, sử dụng KDF để dẫn xuất khóa từ mật khẩu, và hỗ trợ hủy bỏ tác vụ cùng với cập nhật tiến độ.
            Arg:
                input_path: Đường dẫn file cần mã hóa.
                output_path: Đường dẫn file đầu ra.
                password: Mật khẩu để dẫn xuất khóa.
                algorithm: Thuật toán mã hóa.
                progress_callback: Hàm callback để cập nhật tiến độ.
                kdf_type: Loại KDF để dẫn xuất khóa.
                cancel_token: Token để hủy bỏ tác vụ.
            Trả về:
                Tuple[bool, str]: (True, "Success") nếu mã hóa thành công, (False, "Error message") nếu có lỗi."""
        try:
            # Kiểm tra đường dẫn đầu vào và đầu ra khác nhau để tránh mất dữ liệu
            if os.path.abspath(input_path) == os.path.abspath(output_path):
                return False, "Input and output paths must be different to prevent data loss"

            file_size = os.path.getsize(input_path)
            chunk_size = 64 * 1024
            start_time = time.time()

            # Tạo 32 byte salt ngẫu nhiên cho KDF
            salt = CryptoUtils.secure_random_bytes(32)

            # Kiểm tra loại KDF và dẫn xuất khóa tương ứng
            if kdf_type == "argon2":
                key = CryptoUtils.derive_key_argon2(password, salt, 32)
            else:
                key = CryptoUtils.derive_key_pbkdf2(password, salt, 32)

            # Lấy ID thuật toán, trả về lỗi nếu không được hỗ trợ
            # ID này sẽ được lưu trong header để khi giải mã có thể xác định thuật toán đã sử dụng
            algorithm_id = CryptoUtils.ALGORITHM_IDS.get(algorithm)
            if algorithm_id is None:
                return False, f"Unsupported algorithm: {algorithm}"
            
            # Lấy ID KDF, trả về lỗi nếu không được hỗ trợ
            kdf_id = CryptoUtils.KDF_IDS.get(kdf_type)
            if kdf_id is None:
                return False, f"Unsupported KDF type: {kdf_type}"

            # Mở file đầu vào để đọc và file đầu ra để ghi
            with open(input_path, 'rb') as fin, open(output_path, 'wb') as fout:
                # Tạo header với thông tin thuật toán, KDF, salt
                # KDF parameters lấy bộ tham số mặc định tương ứng với loại KDF đã chọn
                kdf_params = (CryptoUtils.ARGON2_DEFAULT_PARAMS
                              if kdf_type == "argon2"
                              else CryptoUtils.PBKDF2_DEFAULT_PARAMS)
                header = CryptoUtils.pack_header(
                    algorithm_id, kdf_id, salt, kdf_params, kdf_type)
                # Ghi header vào file đầu ra trước khi bắt đầu mã hóa dữ liệu                
                fout.write(header)

                # Tạo cancel checker để kiểm tra yêu cầu hủy bỏ trong quá trình mã hóa
                cancel_checker = lambda: self._check_cancellation_encrypt(cancel_token, key, output_path)

                if algorithm == 'AES-256-GCM':
                    # Tạo encryptor AES-GCM cho mã hóa theo dòng
                    encryptor, nonce = CryptoUtils.create_aes_gcm_encryptor(key)
                    # Ghi nonce vào file đầu ra
                    fout.write(nonce)
                    # Ghi 16 byte placeholder cho tag
                    tag_position = fout.tell()
                    fout.write(b'\x00' * 16)

                    # Đọc file theo chunk, mã hóa và ghi vào file đầu ra
                    for chunk, is_cancelled, is_last_chunk in self._chunk_generator(
                        fin, file_size, chunk_size, start_time, progress_callback, cancel_checker, file_size
                    ):
                        if is_cancelled:
                            return chunk
                        # Mã hóa chunk và ghi ngay vào file đầu ra
                        fout.write(encryptor.update(chunk))

                    # Hoàn tất quá trình mã hóa và lấy tag xác thực
                    final_block = encryptor.finalize()
                    if final_block:
                        fout.write(final_block)
                    # Quay lại vị trí placeholder để ghi đè tag thực tế vào file
                    fout.seek(tag_position)
                    fout.write(encryptor.tag)

                elif algorithm == '3DES':
                    # Tạo cipher 3DES CBC cho mã hóa theo dòng
                    cipher, iv = CryptoUtils.create_3des_cipher(key)
                    # Ghi IV vào file đầu ra
                    fout.write(iv)

                    # Đọc file theo chunk, mã hóa và ghi vào file đầu ra
                    # Chunk size (64KB) đã là bội số của block_size (8 bytes)
                    for chunk, is_cancelled, is_last_chunk in self._chunk_generator(
                        fin, file_size, chunk_size, start_time, progress_callback, cancel_checker, file_size
                    ):
                        if is_cancelled:
                            return chunk
                        if is_last_chunk:
                            # Chunk cuối cùng: thêm padding trước khi mã hóa
                            fout.write(cipher.encrypt(CryptoUtils.pad_data(chunk, CryptoUtils.DES3_BLOCK_SIZE)))
                        else:
                            # Chunk không phải cuối: mã hóa
                            fout.write(cipher.encrypt(chunk))

                    # Xử lý trường hợp file rỗng (0 bytes): cần ghi padding block rỗng
                    if file_size == 0:
                        fout.write(cipher.encrypt(CryptoUtils.pad_data(b'', CryptoUtils.DES3_BLOCK_SIZE)))

                elif algorithm == 'Blowfish':
                    # Tạo cipher Blowfish CBC cho mã hóa theo dòng
                    cipher, iv = CryptoUtils.create_blowfish_cipher(key)
                    # Ghi IV vào file đầu ra
                    fout.write(iv)

                    # Đọc file theo chunk, mã hóa và ghi vào file đầu ra
                    # Chunk size (64KB) đã là bội số của block_size (8 bytes)
                    for chunk, is_cancelled, is_last_chunk in self._chunk_generator(
                        fin, file_size, chunk_size, start_time, progress_callback, cancel_checker, file_size
                    ):
                        if is_cancelled:
                            return chunk
                        if is_last_chunk:
                            # Chunk cuối cùng: thêm padding trước khi mã hóa
                            fout.write(cipher.encrypt(CryptoUtils.pad_data(chunk, CryptoUtils.BLOWFISH_BLOCK_SIZE)))
                        else:
                            # Chunk không phải cuối: mã hóa và ghi ngay
                            fout.write(cipher.encrypt(chunk))

                    # Xử lý trường hợp file rỗng (0 byte): cần ghi padding block rỗng
                    if file_size == 0:
                        fout.write(cipher.encrypt(CryptoUtils.pad_data(b'', CryptoUtils.BLOWFISH_BLOCK_SIZE)))

                elif algorithm == 'ChaCha20-Poly1305':
                    # Tạo cipher ChaCha20-Poly1305 cho mã hóa theo dòng
                    cipher = CryptoUtils.create_chacha20_encryptor(key)
                    # Ghi nonce (12 bytes) vào file đầu ra
                    fout.write(cipher.nonce)
                    # Ghi 16 byte placeholder cho tag
                    tag_position = fout.tell()
                    fout.write(b'\x00' * 16)

                    # Đọc file theo chunk, mã hóa và ghi vào file đầu ra
                    for chunk, is_cancelled, is_last_chunk in self._chunk_generator(
                        fin, file_size, chunk_size, start_time, progress_callback, cancel_checker, file_size
                    ):
                        if is_cancelled:
                            return chunk
                        # Mã hóa chunk và ghi vào file đầu ra
                        fout.write(cipher.encrypt(chunk))

                    # Tính toán tag xác thực sau khi mã hóa toàn bộ dữ liệu
                    tag = cipher.digest()
                    # Quay lại vị trí placeholder để ghi đè tag vào file
                    fout.seek(tag_position)
                    fout.write(tag)

                else:
                    return False, f"Unsupported algorithm: {algorithm}"

                if progress_callback:
                    progress_callback(100, "Complete")

            CryptoUtils.wipe_memory(key)
            return True, "File encrypted successfully"

        except Exception as e:
            try:
                if os.path.exists(output_path):
                    os.remove(output_path)
            except Exception:
                pass
            return False, f"Encryption failed: {str(e)}"
    # Hàm giải mã file bất đồng bộ, chạy trong executor để tránh chặn event loop chính của ứng dụng
    async def decrypt_file_async(
        self,
        input_path: str,
        output_path: str,
        password: str,
        progress_callback: Optional[Callable[[int, str], None]] = None,
        kdf_type: str = "argon2",
        cancel_token: Optional[CancellationToken] = None
    ) -> Tuple[bool, str]:
        """ Giải mã file đã được mã hóa bằng các thuật toán được hỗ trợ, sử dụng KDF để dẫn xuất khóa từ mật khẩu, và hỗ trợ hủy bỏ tác vụ cùng với cập nhật tiến độ.
            Arg:
                input_path: Đường dẫn file cần giải mã.
                output_path: Đường dẫn file đầu ra.
                password: Mật khẩu để dẫn xuất khóa.
                progress_callback: Hàm callback để cập nhật tiến độ.
                kdf_type: Loại KDF để dẫn xuất khóa.
                cancel_token: Token để hủy bỏ tác vụ.
            Trả về:
                Tuple[bool, str]: (True, "Success") nếu giải mã thành công, (False, "Error message") nếu có lỗi."""
        loop = asyncio.get_event_loop()
        return await loop.run_in_executor(
            self.executor,
            self._decrypt_file,
            input_path, output_path, password, progress_callback, kdf_type, cancel_token
        )
    # Hàm giải mã file
    def _decrypt_file(
        self,
        input_path: str,
        output_path: str,
        password: str,
        progress_callback: Optional[Callable[[int, str], None]] = None,
        kdf_type: str = "argon2",
        cancel_token: Optional[CancellationToken] = None
    ) -> Tuple[bool, str]:
        """ Giải mã file đã được mã hóa bằng các thuật toán được hỗ trợ, sử dụng KDF để dẫn xuất khóa từ mật khẩu, và hỗ trợ hủy bỏ tác vụ cùng với cập nhật tiến độ.
            Arg:
                input_path: Đường dẫn file cần giải mã.
                output_path: Đường dẫn file đầu ra.
                password: Mật khẩu để dẫn xuất khóa.
                progress_callback: Hàm callback để cập nhật tiến độ.
                kdf_type: Loại KDF để dẫn xuất khóa.
                cancel_token: Token để hủy bỏ tác vụ.
            Trả về:
                Tuple[bool, str]: (True, "Success") nếu giải mã thành công, (False, "Error message") nếu có lỗi."""
        try:
            # Kiểm tra đường dẫn đầu vào và đầu ra khác nhau để tránh mất dữ liệu
            if os.path.abspath(input_path) == os.path.abspath(output_path):
                return False, "Input and output paths must be different to prevent data loss"

            file_size = os.path.getsize(input_path)
            chunk_size = 64 * 1024
            start_time = time.time()

            with open(input_path, 'rb') as fin:
                # Đọc magic bytes để xác định định dạng file và header
                magic = fin.read(8)
                # Kiểm tra magic bytes để xác định xem file có hợp lệ hay không
                if magic == CryptoUtils.HEADER_MAGIC:
                    # Đọc phần còn lại của header
                    raw_header = magic + fin.read(CryptoUtils.HEADER_SIZE - 8)
                    if len(raw_header) < CryptoUtils.HEADER_SIZE:
                        return False, "Malformed encrypted file: header is truncated"
                    try:
                        hdr = CryptoUtils.parse_header(raw_header)
                    except ValueError as ve:
                        return False, f"Malformed encrypted file: {ve}"
                    algorithm = hdr['algorithm']
                    kdf_type = hdr['kdf_type']
                    salt = hdr['salt']
                    kdf_params = hdr['kdf_params']
                else:
                    return False, "Invalid encrypted file format (unrecognised magic bytes)"
                
                # Kiểm tra nếu thuật toán không được hỗ trợ thì trả về lỗi
                if algorithm not in CryptoUtils.ALGORITHM_IDS:
                    return False, f"Unsupported algorithm: {algorithm}"

                # Dẫn xuất khóa từ mật khẩu và salt sử dụng KDF đã chỉ định trong header
                if kdf_type == "argon2":
                    key = CryptoUtils.derive_key_argon2(
                        password, salt, 32,
                        time_cost=kdf_params['time_cost'] if kdf_params else 2,
                        memory_cost=kdf_params['memory_cost'] if kdf_params else 102400,
                        parallelism=kdf_params['parallelism'] if kdf_params else 8
                    )
                else:       # PBKDF2
                    key = CryptoUtils.derive_key_pbkdf2(
                        password, salt, 32, 
                        iterations=kdf_params['iterations'] if kdf_params else 600000
                    )

                # Tạo đường dẫn tạm để ghi dữ liệu giải mã
                temp_output_path = output_path + '.tmp'
                # Tạo cancel checker để kiểm tra yêu cầu hủy bỏ trong quá trình giải mã
                cancel_checker = lambda: self._check_cancellation_decrypt(cancel_token, key, temp_output_path)

                try:
                    with open(temp_output_path, 'wb') as fout:
                        if algorithm == 'AES-256-GCM':
                            nonce = fin.read(12)    # Đọc số nonce 12 byte từ file đầu vào
                            tag = fin.read(16)      # Đọc tag xác thực 16 byte từ file đầu vào

                            header_size = fin.tell()
                            data_size = file_size - header_size

                            # Tạo decryptor AES-GCM cho giải mã theo dòng
                            decryptor = CryptoUtils.create_aes_gcm_decryptor(key, nonce, tag)

                            # Đọc và giải mã theo chunk, ghi ngay vào file đầu ra
                            for chunk, is_cancelled, _ in self._chunk_generator(
                                fin, data_size, chunk_size, start_time, progress_callback, cancel_checker, data_size
                            ):
                                if is_cancelled:
                                    return chunk
                                # Giải mã chunk và ghi ngay vào file đầu ra, không tích lũy trong RAM
                                fout.write(decryptor.update(chunk))

                            # Hoàn tất giải mã và xác thực tag
                            final_block = decryptor.finalize()
                            if final_block:
                                fout.write(final_block)

                        elif algorithm == '3DES':
                            iv = fin.read(8)        # Lấy vector khởi tạo 8 byte từ file đầu vào

                            header_size = fin.tell()
                            data_size = file_size - header_size

                            # Tạo cipher 3DES CBC cho giải mã theo dòng
                            cipher, _ = CryptoUtils.create_3des_cipher(key, iv)

                            # Giải mã theo chunk với cơ chế buffer chunk trước đó
                            # Giữ lại chunk cuối cùng để xử lý unpadding
                            prev_decrypted = None
                            for chunk, is_cancelled, is_last_chunk in self._chunk_generator(
                                fin, data_size, chunk_size, start_time, progress_callback, cancel_checker, data_size
                            ):
                                if is_cancelled:
                                    return chunk
                                decrypted_chunk = cipher.decrypt(chunk)
                                if prev_decrypted is not None:
                                    # Ghi chunk đã giải mã trước đó
                                    fout.write(prev_decrypted)
                                prev_decrypted = decrypted_chunk

                            # Chunk cuối cùng: xử lý unpadding trước khi ghi
                            if prev_decrypted is not None:
                                fout.write(CryptoUtils.unpad_data(prev_decrypted, CryptoUtils.DES3_BLOCK_SIZE))

                        elif algorithm == 'Blowfish':
                            iv = fin.read(8)     # Lấy vector khởi tạo 8 byte từ file đầu vào
                            header_size = fin.tell()
                            data_size = file_size - header_size

                            # Tạo cipher Blowfish CBC cho giải mã theo dòng
                            cipher, _ = CryptoUtils.create_blowfish_cipher(key, iv)

                            # Giải mã theo chunk với cơ chế buffer chunk trước đó
                            # Giữ lại chunk cuối cùng để xử lý unpadding
                            prev_decrypted = None
                            for chunk, is_cancelled, is_last_chunk in self._chunk_generator(
                                fin, data_size, chunk_size, start_time, progress_callback, cancel_checker, data_size
                            ):
                                if is_cancelled:
                                    return chunk
                                decrypted_chunk = cipher.decrypt(chunk)
                                if prev_decrypted is not None:
                                    # Ghi chunk đã giải mã trước đó
                                    fout.write(prev_decrypted)
                                prev_decrypted = decrypted_chunk

                            # Chunk cuối cùng: xử lý unpadding trước khi ghi
                            if prev_decrypted is not None:
                                fout.write(CryptoUtils.unpad_data(prev_decrypted, CryptoUtils.BLOWFISH_BLOCK_SIZE))

                        elif algorithm == 'ChaCha20-Poly1305':
                            nonce = fin.read(12)    # Lấy nonce 12 byte từ file đầu vào
                            tag = fin.read(16)      # Lấy tag 16 byte từ file đầu vào

                            header_size = fin.tell()
                            data_size = file_size - header_size

                            # Tạo cipher ChaCha20-Poly1305 cho giải mã theo dòng
                            cipher = CryptoUtils.create_chacha20_decryptor(key, nonce)

                            # Đọc và giải mã theo chunk, ghi ngay vào file đầu ra
                            for chunk, is_cancelled, _ in self._chunk_generator(
                                fin, data_size, chunk_size, start_time, progress_callback, cancel_checker, data_size
                            ):
                                if is_cancelled:
                                    return chunk
                                # Giải mã chunk và ghi ngay vào file đầu ra
                                fout.write(cipher.decrypt(chunk))

                            # Xác thực tag MAC sau khi giải mã toàn bộ dữ liệu
                            cipher.verify(tag)

                        else:
                            # Không hỗ trợ thuật toán được chỉ định, xóa file tạm nếu đã tạo và trả về lỗi
                            if os.path.exists(temp_output_path):
                                os.remove(temp_output_path)
                            return False, f"Unsupported algorithm: {algorithm}"

                     # Chỉ đổi tên file tạm thành file đầu ra nếu toàn bộ quá trình giải mã thành công và hợp lệ
                    if os.path.exists(output_path):
                        os.remove(output_path)
                    os.rename(temp_output_path, output_path)

                    if progress_callback:
                        progress_callback(100, "Complete")

                except Exception as decrypt_error:
                    # Dọn dẹp file tạm nếu có lỗi xảy ra trong quá trình giải mã
                    if os.path.exists(temp_output_path):
                        os.remove(temp_output_path)
                    raise decrypt_error

            CryptoUtils.wipe_memory(key)
            return True, "File decrypted successfully"

        except Exception as e:
            error_msg = str(e)
            error_type = type(e).__name__

            # Hủy bỏ bởi người dùng
            if "cancelled" in error_msg.lower():
                return False, "Decryption cancelled by user"

            # Sai mật khẩu hoặc tệp bị hỏng dẫn đến lỗi xác thực
            if "InvalidTag" in error_type:
                return False, "Decryption failed: wrong password or corrupted file (authentication tag mismatch)"
            if "mac check failed" in error_msg.lower():
                return False, "Decryption failed: wrong password or corrupted file (MAC verification failed)"
            if "padding" in error_msg.lower():
                return False, "Decryption failed: wrong password or corrupted file (invalid padding)"
            if "verification" in error_msg.lower() or "tag" in error_msg.lower():
                return False, "Decryption failed: wrong password or corrupted file"

            # Lỗi định dạng file hoặc dữ liệu bị cắt ngắn
            if "truncated" in error_msg.lower() or "not enough" in error_msg.lower():
                return False, "Decryption failed: malformed or truncated encrypted file"
            if "unpack" in error_msg.lower():
                return False, "Decryption failed: malformed encrypted file"

            # Thuật toán hoặc định dạng không được hỗ trợ
            if "unsupported" in error_msg.lower():
                return False, f"Decryption failed: unsupported algorithm or format ({error_msg})"

            # Các lỗi khác không được phân loại cụ thể
            if error_msg:
                return False, f"Decryption failed: {error_msg}"
            else:
                return False, f"Decryption failed: {error_type}"
