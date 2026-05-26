from app.domain.value_objects.secret_type import SecretType
from app.shared.constants import REMEDIATION_BASE


class RecommendationService:
    """
    Servicio de remediación defensiva.
    Asocia recomendaciones detalladas de mitigación según la taxonomía del secreto detectado.
    """

    def generate_recommendation(self, secret_type: SecretType) -> str:
        """
        Retorna la recomendación defensiva detallada correspondiente al tipo de secreto expuesto.
        """
        return REMEDIATION_BASE.get(
            secret_type.name,
            "Revisar el valor identificado, verificar su nivel de criticidad y externalizarlo de forma segura."
        )
