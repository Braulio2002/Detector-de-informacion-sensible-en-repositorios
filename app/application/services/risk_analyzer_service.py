from app.domain.value_objects.finding_severity import FindingSeverity
from app.domain.value_objects.secret_type import SecretType


class RiskAnalyzerService:
    """
    Servicio de análisis de riesgo contextual. 
    Determina la severidad oficial de un hallazgo basándose en los rangos de puntaje (scoring).
    """

    def analyze_severity(self, _secret_type: SecretType, score: float) -> FindingSeverity:
        """
        Determina el nivel de severidad en función del score asignado al secreto:
          - 0  a 20:  INFO / Bajo
          - 21 a 50:  Medio
          - 51 a 75:  Alto
          - 76 a 100: Crítico
        """
        if score >= 76.0:
            return FindingSeverity.CRITICAL
        elif score >= 51.0:
            return FindingSeverity.HIGH
        elif score >= 21.0:
            return FindingSeverity.MEDIUM
        else:
            # Si el score está entre 0 y 20 se clasifica como de Severidad Baja / Informativo
            return FindingSeverity.LOW
