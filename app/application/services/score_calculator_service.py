from typing import List
from app.domain.value_objects.secret_type import SecretType


class ScoreCalculatorService:
    """
    Servicio de cálculo de puntuación (Scoring).
    Asigna scores numéricos individuales y calcula el riesgo global de un repositorio.
    """

    def calculate_finding_score(self, secret_type: SecretType, context_desc: str) -> float:
        """
        Calcula un score de riesgo entre 0 y 100 para un hallazgo específico,
        basado en el tipo de secreto y el contexto (palabras claves).
        """
        # Puntajes base definidos en los requerimientos del proyecto
        base_scores = {
            SecretType.PRIVATE_KEY: 100.0,
            SecretType.CLOUD_CREDENTIAL: 95.0,
            SecretType.TOKEN: 90.0,  # Token específico/de producción
            SecretType.DATABASE_URL: 85.0,
            SecretType.JWT_SECRET: 85.0,
            SecretType.PASSWORD: 75.0,
            SecretType.ENV_FILE: 60.0,
            SecretType.HIGH_ENTROPY_STRING: 40.0,
            SecretType.CERTIFICATE: 25.0,
            SecretType.UNKNOWN_SECRET: 25.0
        }

        score = base_scores.get(secret_type, 25.0)

        # Ajuste contextual secundario (e.g. degradar si se especifica explícitamente "genérico" o "test")
        desc_lower = context_desc.lower()
        if "test" in desc_lower or "dev" in desc_lower or "sandbox" in desc_lower:
            # Reducir penalización si es explícito de pruebas
            score = max(20.0, score - 15.0)
        elif "genérico" in desc_lower or "probable" in desc_lower:
            # Si el token es catalogado como genérico probable, baja a 50
            if secret_type == SecretType.TOKEN:
                score = 50.0

        return score

    def calculate_repository_score(self, finding_scores: List[float]) -> float:
        """
        Calcula el score de riesgo consolidado del repositorio.

        Para evitar la dilución del riesgo (donde miles de líneas limpias diluyen
        el impacto de una sola credencial crítica), se utiliza la heurística de seguridad
        del hallazgo más crítico (Puntaje Máximo).
        """
        if not finding_scores:
            return 0.0
        return max(finding_scores)
