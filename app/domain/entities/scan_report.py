from dataclasses import dataclass
from datetime import datetime
from app.domain.entities.secret_finding import SecretFinding
from app.domain.value_objects.risk_level import RiskLevel


@dataclass
class ScanReport:
    total_archivos_analizados: int
    total_archivos_omitidos: int
    total_hallazgos: int
    hallazgos_criticos: int
    hallazgos_altos: int
    hallazgos_medios: int
    hallazgos_bajos: int
    findings: list[SecretFinding]
    # Formato: [{"archivo": str, "tipo_error": str, "mensaje_error": str, "fecha_analisis": datetime}]
    errores: list[dict]
    fecha_analisis: datetime
    score_general: float
    nivel_riesgo: RiskLevel
