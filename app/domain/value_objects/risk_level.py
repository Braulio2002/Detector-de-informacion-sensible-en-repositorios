from enum import Enum


class RiskLevel(Enum):
    LOW = "Bajo"
    MEDIUM = "Medio"
    HIGH = "Alto"
    CRITICAL = "Crítico"

    def __str__(self) -> str:
        return self.value
