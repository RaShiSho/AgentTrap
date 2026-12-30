"""Thread-safe, stderr-based progress reporting for SC01 commands."""
import contextlib
import os
import sys
import threading
import time
from datetime import datetime


def format_elapsed(seconds):
    seconds = max(0, int(seconds))
    hours, rem = divmod(seconds, 3600)
    minutes, secs = divmod(rem, 60)
    return f"{hours:02d}:{minutes:02d}:{secs:02d}"


class _NoopStage:
    def update(self, detail=None):
        return None

    def set_status(self, status):
        return None


class Stage:
    def __init__(self, name, detail=None):
        self.name = name
        self.detail = detail
        self.start_monotonic = time.monotonic()
        self.start_clock = datetime.now().strftime("%H:%M:%S")
        self._status = None

    @property
    def elapsed(self):
        return time.monotonic() - self.start_monotonic

    @property
    def elapsed_text(self):
        return format_elapsed(self.elapsed)

    def update(self, detail=None):
        if detail is not None:
            self.detail = detail

    def set_status(self, status):
        self._status = status

    def detail_suffix(self):
        return f" | {self.detail}" if self.detail else ""


class ProgressReporter:
    """Emit START/DONE/heartbeat lines to stderr without polluting stdout."""

    def __init__(self, enabled=True, interval=10.0, stream=None):
        self.enabled = bool(enabled) and os.environ.get("SC01_NO_PROGRESS", "") != "1"
        self.interval = max(0.05, float(interval))
        self.stream = stream if stream is not None else sys.stderr
        self._lock = threading.RLock()
        self._stack = []
        self._stop = threading.Event()
        self._thread = None
        self._closed = False

    def _now(self):
        return datetime.now().strftime("%H:%M:%S")

    def _emit(self, text):
        if not self.enabled:
            return
        try:
            with self._lock:
                self.stream.write(text + "\n")
                self.stream.flush()
        except Exception:
            # Progress output must never break an experiment.
            pass

    def _ensure_thread(self):
        if not self.enabled:
            return
        if self._thread is None or not self._thread.is_alive():
            self._stop.clear()
            self._thread = threading.Thread(
                target=self._heartbeat, name="sc01-progress", daemon=True
            )
            self._thread.start()

    def _heartbeat(self):
        while not self._stop.wait(self.interval):
            with self._lock:
                if not self._stack:
                    continue
                stage = self._stack[-1]
                name = stage.name
                elapsed = stage.elapsed_text
                detail = stage.detail_suffix()
            self._emit(
                f"[SC01 {self._now()}] RUN   {name}{detail} | elapsed={elapsed}"
            )

    def stage(self, name, detail=None):
        if not self.enabled:
            return contextlib.nullcontext(_NoopStage())
        stage = Stage(name, detail)
        return self._stage_context(stage)

    @contextlib.contextmanager
    def _stage_context(self, stage):
        with self._lock:
            self._stack.append(stage)
        self._emit(
            f"[SC01 {self._now()}] START {stage.name}{stage.detail_suffix()}"
        )
        self._ensure_thread()
        status = "DONE"
        try:
            yield stage
        except BaseException:
            status = "FAILED"
            raise
        finally:
            if stage._status:
                status = stage._status
            with self._lock:
                if self._stack and self._stack[-1] is stage:
                    self._stack.pop()
                elif stage in self._stack:
                    self._stack.remove(stage)
            self._emit(
                f"[SC01 {self._now()}] {status:<5} {stage.name}{stage.detail_suffix()}"
                f" | elapsed={stage.elapsed_text}"
            )

    def message(self, text):
        if not self.enabled:
            return
        with self._lock:
            top = self._stack[-1] if self._stack else None
            elapsed = f" | elapsed={top.elapsed_text}" if top else ""
        self._emit(f"[SC01 {self._now()}] INFO  {text}{elapsed}")

    def update(self, detail=None):
        """Update the detail of the current innermost stage."""
        if not self.enabled or detail is None:
            return
        with self._lock:
            if self._stack:
                self._stack[-1].update(detail)

    def close(self):
        if self._closed:
            return
        self._closed = True
        self._stop.set()
        thread = self._thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=0.2)
