import os
import secrets
from typing import Callable, Optional


class FileWiper:
    """
    Chức năng: Xóa tệp bằng cách ghi đè dữ liệu trước khi xóa hẳn khỏi hệ thống.

    LƯU Ý QUAN TRỌNG VỀ GIỚI HẠN CỦA TOOL:

    * **Vấn đề với SSD, USB và thẻ nhớ:** Các thiết bị lưu trữ dạng flash này thường dùng cơ chế Wear Leveling (cân bằng độ mòn). Tức là khi tool ra lệnh ghi đè, bộ điều khiển của ổ cứng có thể sẽ ghi data mới sang một block nhớ vật lý khác để bảo vệ tuổi thọ ổ, thay vì đè thẳng lên block cũ. Do đó, dữ liệu gốc ở mức vật lý có thể vẫn còn sót lại và các bên chuyên cứu dữ liệu (can thiệp sâu vào phần cứng) vẫn có thể khôi phục được. Đây là giới hạn cứng của thiết bị, phần mềm ở tầng user bình thường không thể can thiệp triệt để.
    * **Vấn đề với Hệ thống tập tin (File System):** Nếu dùng các file system dạng Journaling hoặc Copy-on-Write, hệ điều hành có thể vẫn lưu lại vết hoặc các bản sao cũ của data trong file log, snapshot, hoặc các block lưu trữ dự phòng.
    * **Đồng bộ đám mây:** Nếu thư mục đang bật đồng bộ (OneDrive, Google Drive, v.v.) thì xóa ở local vẫn có thể còn bản sao trên cloud.

    Tóm lại: Chức năng này hoạt động theo kiểu "best effort", chạy chuẩn và hiệu quả nhất trên ổ cứng HDD cơ truyền thống. Chức năng này chủ yếu phù hợp để làm project học tập và demo thuật toán. Nó KHÔNG đảm bảo dữ liệu bị xóa vĩnh viễn 100% trên mọi loại ổ cứng hiện nay.

    Thực tế với dữ liệu cực kỳ nhạy cảm lưu trên SSD/Flash, giải pháp an toàn nhất là mã hóa toàn bộ ổ đĩa (Full Disk Encryption) ngay từ đầu rồi hủy khóa giải mã, hoặc đơn giản là... đập nát cái ổ đĩa đó đi.
    """

    # Thông tin mô tả phương pháp để giao diện dùng làm nhãn và lời giải thích
    METHODS = {
        'quick': {
            'label': 'Quick Overwrite',
            'passes': 1,
            'description': '1 pass of zeros — fast but minimal.',
        },
        'dod': {
            'label': 'DoD-style Overwrite',
            'passes': 7,
            'description': '7 passes with fixed and random patterns (inspired by DoD 5220.22-M).',
        },
        'gutmann': {
            'label': 'Gutmann-style Overwrite',
            'passes': 35,
            'description': '35 passes with varied patterns (inspired by Gutmann method). Slowest option.',
        },
    }

    SSD_WARNING = (
        "On SSDs, flash drives, and modern storage, overwriting may not erase "
        "the underlying flash cells due to wear-leveling.  This tool cannot "
        "guarantee that data is unrecoverable on such media."
    )

    # Số lần đổi tên ngẫu nhiên trước khi xóa để che bớt tên gốc của tệp
    FILENAME_RENAME_ATTEMPTS = 10

    @staticmethod
    def validate_file_path(file_path: str) -> Optional[str]:
        """
        Kiểm tra trước khi xóa.

        Trả về chuỗi báo lỗi nếu đường dẫn không hợp lệ.
        Nếu mọi thứ ổn thì trả về *None*.
        """
        if not file_path:
            return "No file path provided."
        if not os.path.exists(file_path):
            return "File does not exist."
        if not os.path.isfile(file_path):
            return "Path is not a regular file (directories are not supported)."
        try:
            os.path.getsize(file_path)
        except OSError:
            return "Cannot access file (permission denied or I/O error)."
        return None

    @staticmethod
    def wipe_file(
        file_path: str,
        method: str = "quick",
        progress_callback: Optional[Callable[[int], None]] = None
    ) -> bool:
        """
        Ghi đè nội dung của tệp rồi xóa tệp trong khả năng tốt nhất.

        Tham số:
            file_path: Đường dẫn tới tệp cần xóa.
            method: Phương pháp ghi đè, gồm 'quick', 'dod' hoặc 'gutmann'.
            progress_callback: Hàm nhận tiến trình từ 0 đến 100 nếu cần hiển thị.

        Kết quả trả về:
            Trả về True nếu quá trình ghi đè và xóa hoàn tất.
            Trả về False nếu có lỗi xảy ra.

        Lưu ý:
            Trên ổ thể rắn và các thiết bị nhớ dùng chip nhớ, dữ liệu đã ghi đè
            vẫn có thể bị khôi phục do cơ chế dàn đều ô nhớ. Hãy đọc phần mô tả
            của lớp để hiểu đầy đủ giới hạn này.
        """
        error = FileWiper.validate_file_path(file_path)
        if error is not None:
            return False

        file_size = os.path.getsize(file_path)

        if method == "quick":
            passes = [(b'\x00',)]
        elif method == "dod":
            passes = [
                (b'\xF6',), (b'\x00',), (b'\xFF',),
                (b'\x96',), (b'\x00',), (b'\xFF',),
                (secrets.token_bytes,)
            ]
        elif method == "gutmann":
            passes = []
            passes.extend([(secrets.token_bytes,)] * 4)
            patterns = [
                b'\x55', b'\xAA', b'\x92', b'\x49', b'\x24',
                b'\x00', b'\x11', b'\x22', b'\x33', b'\x44',
                b'\x55', b'\x66', b'\x77', b'\x88', b'\x99',
                b'\xAA', b'\xBB', b'\xCC', b'\xDD', b'\xEE',
                b'\xFF', b'\x92', b'\x49', b'\x24', b'\x00'
            ]
            passes.extend([(p,) for p in patterns])
            passes.extend([(secrets.token_bytes,)] * 6)
        else:
            return False

        total_passes = len(passes)

        try:
            for pass_num, pattern_tuple in enumerate(passes):
                pattern = pattern_tuple[0]

                with open(file_path, 'r+b') as f:
                    bytes_written = 0
                    chunk_size = 64 * 1024

                    while bytes_written < file_size:
                        chunk_to_write = min(chunk_size, file_size - bytes_written)

                        if callable(pattern):
                            data = pattern(chunk_to_write)
                        else:
                            data = pattern * chunk_to_write

                        f.write(data[:chunk_to_write])
                        bytes_written += chunk_to_write

                        if progress_callback:
                            overall_progress = int(
                                ((pass_num + (bytes_written / file_size)) / total_passes) * 100
                            )
                            progress_callback(overall_progress)

                    f.flush()
                    os.fsync(f.fileno())
        except (OSError, IOError):
            return False

        # Đổi tên tệp nhiều lần để làm mờ dấu vết của tên ban đầu
        dir_path = os.path.dirname(file_path)

        for _ in range(FileWiper.FILENAME_RENAME_ATTEMPTS):
            random_name = ''.join(secrets.choice('abcdefghijklmnopqrstuvwxyz0123456789') for _ in range(16))
            new_path = os.path.join(dir_path, random_name)
            try:
                os.rename(file_path, new_path)
                file_path = new_path
            except OSError:
                # Việc đổi tên có thể thất bại trên một số hệ thống tệp; nếu vậy vẫn tiếp tục xóa
                break

        # Xóa tệp khỏi ổ đĩa
        try:
            os.remove(file_path)
            return True
        except OSError:
            return False
