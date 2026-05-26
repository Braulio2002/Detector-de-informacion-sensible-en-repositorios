import logging
import sys
from typing import Optional


def setup_logger(name: Optional[str] = "sensitive_info_detector") -> logging.Logger:
    """Configura y devuelve una instancia de logging con formato estandarizado."""
    logger = logging.getLogger(name)

    # Evita duplicidad de handlers si ya está configurado
    if not logger.handlers:
        logger.setLevel(logging.INFO)

        # Formato limpio para consola
        formatter = logging.Formatter(
            "[%(asctime)s] [%(levelname)s] %(message)s",
            datefmt="%H:%M:%S"
        )

        console_handler = logging.StreamHandler(sys.stdout)
        console_handler.setFormatter(formatter)
        logger.addHandler(console_handler)

        # Prevenir propagación de eventos
        logger.propagate = False

    return logger
