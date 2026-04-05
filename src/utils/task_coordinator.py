import threading
from typing import Optional, Callable, Any


class CancellationToken:
    """ Token để yêu cầu hủy bỏ một tác vụ đang chạy. """

    def __init__(self):
        self._cancelled = threading.Event()

    def cancel(self):
        """Yêu cầu hủy bỏ tác vụ."""
        self._cancelled.set()

    def is_cancelled(self) -> bool:
        """Kiểm tra xem tác vụ đã được yêu cầu hủy bỏ chưa."""
        return self._cancelled.is_set()

    def reset(self):
        """Đặt lại trạng thái hủy bỏ, cho phép tái sử dụng token cho tác vụ mới."""
        self._cancelled.clear()


class TaskGuard:
    """
    Guard để đảm bảo rằng chỉ có một tác vụ chạy tại một thời điểm. Sử dụng lock để đồng bộ hóa truy cập.
    """

    def __init__(self):
        self._lock = threading.Lock()
        self._running = False
        self._current_thread: Optional[threading.Thread] = None

    def try_acquire(self) -> bool:
        """
        Thử cố gắng bắt đầu một tác vụ mới. Trả về True nếu thành công, False nếu đã có tác vụ đang chạy.
        """
        with self._lock:
            if self._running:
                return False
            self._running = True
            self._current_thread = threading.current_thread()
            return True

    def release(self):
        """ Kết thúc tác vụ hiện tại."""
        with self._lock:
            self._running = False
            self._current_thread = None

    def is_running(self) -> bool:
        """Kiểm tra xem tác vụ có đang chạy không."""
        with self._lock:
            return self._running

    def __enter__(self):
        if not self.try_acquire():
            raise RuntimeError("Task already running")
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.release()
        return False


class TaskContext:
    """
    Context để quản lý một tác vụ, bao gồm việc bắt đầu, kết thúc và hủy bỏ tác vụ. 
    Sử dụng TaskGuard để đảm bảo chỉ có một tác vụ chạy tại một thời điểm và CancellationToken để yêu cầu hủy bỏ tác vụ.
    """

    def __init__(self):
        self.token = CancellationToken()
        self.guard = TaskGuard()

    def start(self) -> bool:
        """
        Bắt đầu một tác vụ mới. Trả về True nếu tác vụ được bắt đầu thành công, False nếu đã có tác vụ đang chạy.
        """
        if not self.guard.try_acquire():
            return False
        self.token.reset()
        return True

    def finish(self):
        """Đánh dấu tác vụ hiện tại đã hoàn thành và giải phóng guard."""
        if self.guard.is_running():
            self.guard.release()

    def cancel(self):
        """Yêu cầu hủy bỏ tác vụ hiện tại."""
        self.token.cancel()

    def is_running(self) -> bool:
        """Kiểm tra xem tác vụ có đang chạy không."""
        return self.guard.is_running()

    def is_cancelled(self) -> bool:
        """Kiểm tra xem đã yêu cầu hủy bỏ chưa."""
        return self.token.is_cancelled()
