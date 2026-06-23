from __future__ import annotations

import logging
import sys
from datetime import date
from logging import Handler, LogRecord
from pathlib import Path

from opencmail.config import LoggingConfig

_CONFIGURED = False
_LOG_FORMAT = "%(asctime)s | %(levelname)s | %(name)s | %(message)s"
_DATE_FORMAT = "%Y-%m-%d %H:%M:%S"


class DailyFileHandler(Handler):
    """按日期写入日志文件，如 logs/opencmail-2026-06-23.log"""

    def __init__(self, log_dir: Path, prefix: str = "opencmail") -> None:
        super().__init__()
        self.log_dir = log_dir
        self.prefix = prefix
        self._current_date: str | None = None
        self._stream = None

    def _open_for_today(self) -> None:
        today = date.today().isoformat()
        if today == self._current_date and self._stream:
            return
        if self._stream:
            self._stream.close()
        self.log_dir.mkdir(parents=True, exist_ok=True)
        path = self.log_dir / f"{self.prefix}-{today}.log"
        self._stream = path.open("a", encoding="utf-8")
        self._current_date = today

    def emit(self, record: LogRecord) -> None:
        try:
            self._open_for_today()
            assert self._stream is not None
            self._stream.write(self.format(record) + "\n")
            self._stream.flush()
        except Exception:
            self.handleError(record)

    def close(self) -> None:
        if self._stream:
            self._stream.close()
            self._stream = None
        super().close()


class FlushingStreamHandler(logging.StreamHandler):
    def emit(self, record: LogRecord) -> None:
        super().emit(record)
        self.flush()


def setup_logging(config: LoggingConfig | None = None) -> None:
    global _CONFIGURED
    cfg = config or LoggingConfig()

    root = logging.getLogger("opencmail")
    root.handlers.clear()
    root.setLevel(logging.DEBUG)
    root.propagate = False

    if not cfg.enabled:
        root.addHandler(logging.NullHandler())
        _CONFIGURED = True
        return

    level = getattr(logging, cfg.level.upper(), logging.INFO)
    formatter = logging.Formatter(_LOG_FORMAT, datefmt=_DATE_FORMAT)

    file_handler = DailyFileHandler(Path(cfg.dir), cfg.file_prefix)
    file_handler.setLevel(level)
    file_handler.setFormatter(formatter)
    root.addHandler(file_handler)

    if cfg.console:
        console = FlushingStreamHandler(sys.stdout)
        console.setLevel(level)
        console.setFormatter(formatter)
        root.addHandler(console)

    _CONFIGURED = True


def get_logger(name: str) -> logging.Logger:
    if not _CONFIGURED:
        setup_logging()
    return logging.getLogger(f"opencmail.{name}")
