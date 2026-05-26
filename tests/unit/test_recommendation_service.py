from app.application.services.recommendation_service import RecommendationService
from app.domain.value_objects.secret_type import SecretType

def test_recommendation_mapping():
    """Valida la generación de pautas de remedición precisas por tipo de exposición."""
    service = RecommendationService()
    
    # Archivos .env deben sugerir inclusión en .gitignore
    rec_env = service.generate_recommendation(SecretType.ENV_FILE)
    assert "gitignore" in rec_env.lower()
    
    # Passwords expuestas deben advertir sobre hardcodeo
    rec_pwd = service.generate_recommendation(SecretType.PASSWORD)
    assert "hardcodear" in rec_pwd.lower()
    
    # Credenciales de nube expuestas deben advertir sobre auditoría y privilegios
    rec_cloud = service.generate_recommendation(SecretType.CLOUD_CREDENTIAL)
    assert "privilegios" in rec_cloud.lower()
    
    # Fallback genérico para tipos desconocidos
    rec_unknown = service.generate_recommendation(SecretType.UNKNOWN_SECRET)
    assert len(rec_unknown) > 20
