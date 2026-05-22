"""Logging configuration for FraudShieldAI."""
import logging
import sys
from datetime import datetime


def setup_logger(
    name: str,
    level: int = logging.INFO,
    log_file: str = None,
    format_str: str = None,
) -> logging.Logger:
    """Set up a logger with console and optional file handler."""
    logger = logging.getLogger(name)
    if logger.handlers:
        return logger

    logger.setLevel(level)

    if format_str is None:
        format_str = "%(asctime)s [%(name)s] %(levelname)s: %(message)s"

    formatter = logging.Formatter(format_str, datefmt="%Y-%m-%d %H:%M:%S")

    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setLevel(level)
    console_handler.setFormatter(formatter)
    logger.addHandler(console_handler)

    if log_file:
        file_handler = logging.FileHandler(log_file)
        file_handler.setLevel(level)
        file_handler.setFormatter(formatter)
        logger.addHandler(file_handler)

    return logger
