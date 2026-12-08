"""One-line logs to terminal and runtime/logs/<program>.log."""
import logging
import sys
from pathlib import Path

from .config import LOG_DIR


def get_logger(program: str) -> logging.Logger:
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    logger = logging.getLogger(f"treasury.{program}")
    logger.setLevel(logging.INFO)
    logger.propagate = False
    if logger.handlers:
        return logger
    fmt = logging.Formatter(f"{program:<8s} %(asctime)s  %(message)s", "%H:%M:%S")
    # Write to stdout (not the default stderr) so PowerShell does not treat
    # ordinary log lines as command errors.
    stream = logging.StreamHandler(sys.stdout)
    stream.setFormatter(fmt)
    file_handler = logging.FileHandler(Path(LOG_DIR) / f"{program}.log", encoding="utf-8")
    file_handler.setFormatter(fmt)
    logger.addHandler(stream)
    logger.addHandler(file_handler)
    return logger
