from enum import Enum


class FindingSeverity(Enum):
    INFO = "INFO"
    LOW = "Bajo"
    MEDIUM = "Medio"
    HIGH = "Alto"
    CRITICAL = "Crítico"

    def __str__(self) -> str:
        return self.value
