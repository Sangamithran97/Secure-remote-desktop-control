"""
Structured Logging & Audit Trail for Secured Remote Desktop Controller
======================================================================

Provides three log streams:
1. Console  — Human-readable, INFO level (operational monitoring)
2. File     — Detailed DEBUG level with source location (debugging)
3. Audit    — Security events only (WARNING+), for incident response

Log files are stored in the 'logs/' directory with timestamped names.
"""

import os
import logging
from datetime import datetime


def setup_logger(name: str, log_dir: str = "logs") -> logging.Logger:
    """
    Create a structured logger with console, file, and audit outputs.

    Args:
        name:    Logger name (typically "server" or "client").
        log_dir: Directory for log files (created if it doesn't exist).

    Returns:
        Configured logging.Logger instance.
    """
    os.makedirs(log_dir, exist_ok=True)

    logger = logging.getLogger(name)
    logger.setLevel(logging.DEBUG)

    # Avoid duplicate handlers if called multiple times
    if logger.handlers:
        return logger

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    # ---- Console Handler (INFO+) ----
    console = logging.StreamHandler()
    console.setLevel(logging.INFO)
    console.setFormatter(
        logging.Formatter(
            "%(asctime)s │ %(levelname)-8s │ %(message)s",
            datefmt="%H:%M:%S",
        )
    )

    # ---- File Handler (DEBUG+) ----
    file_handler = logging.FileHandler(
        os.path.join(log_dir, f"{name}_{timestamp}.log"),
        encoding="utf-8",
    )
    file_handler.setLevel(logging.DEBUG)
    file_handler.setFormatter(
        logging.Formatter(
            "%(asctime)s │ %(levelname)-8s │ %(name)s │ "
            "%(funcName)s:%(lineno)d │ %(message)s"
        )
    )

    # ---- Audit Handler (WARNING+ security events) ----
    audit_handler = logging.FileHandler(
        os.path.join(log_dir, f"audit_{timestamp}.log"),
        encoding="utf-8",
    )
    audit_handler.setLevel(logging.WARNING)
    audit_handler.setFormatter(
        logging.Formatter("%(asctime)s │ AUDIT │ %(message)s")
    )

    logger.addHandler(console)
    logger.addHandler(file_handler)
    logger.addHandler(audit_handler)

    return logger
