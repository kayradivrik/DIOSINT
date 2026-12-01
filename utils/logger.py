"""
utils/logger.py — Merkezi Denetim İzli (Audit) Loglama Motoru
==============================================================
- Tüm tarama oturumlarını, hataları ve dışa aktarımları logs/diosint.log
  dosyasına döngüsel (RotatingFileHandler, 5 MB x 3 yedek) olarak yazar.
- --verbose ile konsola ayrıntılı debug akışı açar.
- --raw-json / --quiet modlarında terminal gürültüsünü bastırır.
"""

from __future__ import annotations

import logging
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Optional

from config import LOGS_DIR


def get_logger(name: str = "diosint") -> logging.Logger:
    logger = logging.getLogger(name)
    if not logger.handlers:
        configure_logging(verbose=False)
    return logger


def configure_logging(
    *,
    verbose: bool = False,
    quiet: bool = False,
    log_file: Optional[Path] = None,
) -> logging.Logger:
    """Merkezi DIOSINT logger'ını yapılandırır."""
    root_logger = logging.getLogger("diosint")
    root_logger.setLevel(logging.DEBUG)
    root_logger.propagate = False

    # Eski handler'ları temizle
    for handler in list(root_logger.handlers):
        root_logger.removeHandler(handler)
        try:
            handler.close()
        except Exception:
            pass

    target_log = Path(log_file) if log_file else (LOGS_DIR / "diosint.log")
    target_log.parent.mkdir(parents=True, exist_ok=True)

    file_fmt = logging.Formatter(
        "%(asctime)s | %(levelname)-7s | %(name)s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    file_handler = RotatingFileHandler(
        target_log,
        maxBytes=5 * 1024 * 1024,
        backupCount=3,
        encoding="utf-8",
    )
    file_handler.setLevel(logging.DEBUG)
    file_handler.setFormatter(file_fmt)
    root_logger.addHandler(file_handler)

    if verbose and not quiet:
        stream_handler = logging.StreamHandler()
        stream_handler.setLevel(logging.DEBUG)
        stream_handler.setFormatter(logging.Formatter("[%(levelname)s] %(name)s: %(message)s"))
        root_logger.addHandler(stream_handler)

    return root_logger


logger = get_logger("diosint")
