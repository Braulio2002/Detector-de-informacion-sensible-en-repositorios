from dataclasses import dataclass
from datetime import datetime
from app.domain.value_objects.finding_severity import FindingSeverity
from app.domain.value_objects.secret_type import SecretType


@dataclass
class SecretFinding:
    archivo: str
    linea: int  # 0 si no aplica (ej. secretos en nombres de archivo)
    tipo_secreto: SecretType
    severidad: FindingSeverity
    score: float
    evidencia_enmascarada: str
    descripcion: str
    recomendacion: str
    origen: str  # "archivo" o "git_history"
    fecha_analisis: datetime
