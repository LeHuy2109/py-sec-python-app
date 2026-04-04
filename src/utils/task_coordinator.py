"""
Task coordination utilities for UI operations.

Provides mechanisms for:
- Cancellation of long-running tasks
- Thread-safe task state management
- Prevention of duplicate concurrent operations
"""

import threading
from typing import Optional, Callable, Any


class CancellationToken:
    """A token that can be used to request cancellation of an operation."""

    def __init__(self):
        self._cancelled = threading.Event()

    def cancel(self):
        """Request cancellation of the operation."""
        self._cancelled.set()

    def is_cancelled(self) -> bool:
        """Check if cancellation has been requested."""
        return self._cancelled.is_set()

    def reset(self):
        """Reset the cancellation state (for token reuse)."""
        self._cancelled.clear()


class TaskGuard:
    """
    Guards against duplicate concurrent execution of the same task.

    Use this to prevent users from clicking the same button multiple times
    and starting duplicate operations.
    """

    def __init__(self):
        self._lock = threading.Lock()
        self._running = False
        self._current_thread: Optional[threading.Thread] = None

    def try_acquire(self) -> bool:
        """
        Try to acquire the guard. Returns True if acquired, False if already running.
        Call release() when done.
        """
        with self._lock:
            if self._running:
                return False
            self._running = True
            self._current_thread = threading.current_thread()
            return True

    def release(self):
        """Release the guard."""
        with self._lock:
            self._running = False
            self._current_thread = None

    def is_running(self) -> bool:
        """Check if a task is currently running."""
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
    Context for a long-running task with cancellation and progress tracking.

    Combines a cancellation token and task guard for convenient use.
    """

    def __init__(self):
        self.token = CancellationToken()
        self.guard = TaskGuard()

    def start(self) -> bool:
        """
        Start a new task. Returns True if started, False if already running.
        """
        if not self.guard.try_acquire():
            return False
        self.token.reset()
        return True

    def finish(self):
        """Mark task as finished. Safe to call multiple times."""
        if self.guard.is_running():
            self.guard.release()

    def cancel(self):
        """Request cancellation of the current task."""
        self.token.cancel()

    def is_running(self) -> bool:
        """Check if task is currently running."""
        return self.guard.is_running()

    def is_cancelled(self) -> bool:
        """Check if cancellation has been requested."""
        return self.token.is_cancelled()
