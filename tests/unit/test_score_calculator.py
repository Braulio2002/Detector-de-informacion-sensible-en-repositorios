from app.application.services.score_calculator_service import ScoreCalculatorService
from app.domain.value_objects.secret_type import SecretType

def test_individual_finding_scores():
    """Valida los puntajes base exactos definidos en los requisitos de negocio."""
    service = ScoreCalculatorService()
    
    assert service.calculate_finding_score(SecretType.PRIVATE_KEY, "Llave Privada SSH") == 100.0
    assert service.calculate_finding_score(SecretType.CLOUD_CREDENTIAL, "AWS Access Key") == 95.0
    assert service.calculate_finding_score(SecretType.DATABASE_URL, "postgres connection string") == 85.0
    assert service.calculate_finding_score(SecretType.PASSWORD, "db root pwd") == 75.0
    assert service.calculate_finding_score(SecretType.ENV_FILE, ".env file found") == 60.0
    assert service.calculate_finding_score(SecretType.HIGH_ENTROPY_STRING, "high shannon entropy") == 40.0

def test_contextual_score_reduction():
    """Valida la degradación segura de criticidad para entornos no productivos."""
    service = ScoreCalculatorService()
    
    normal_score = service.calculate_finding_score(SecretType.PASSWORD, "Administrador Contraseña")
    test_score = service.calculate_finding_score(SecretType.PASSWORD, "Contraseña de sandbox de test")
    
    # Comprobar reducción en credenciales de pruebas
    assert test_score < normal_score
    assert test_score == 60.0  # 75.0 - 15.0

def test_generic_token_fallback():
    """Valida la reasignación de tokens a un score genérico probable."""
    service = ScoreCalculatorService()
    
    live_token_score = service.calculate_finding_score(SecretType.TOKEN, "Live stripe credentials")
    generic_token_score = service.calculate_finding_score(SecretType.TOKEN, "Token genérico probable")
    
    assert live_token_score == 90.0
    assert generic_token_score == 50.0

def test_no_dilution_repository_score():
    """Verifica que el score del repositorio refleje la amenaza más alta encontrada (Máximo)."""
    service = ScoreCalculatorService()
    
    # Aunque haya 3 hallazgos bajos e informativos y 1 crítico, el score global del repositorio debe ser CRÍTICO
    finding_scores = [25.0, 40.0, 100.0, 60.0]
    
    assert service.calculate_repository_score(finding_scores) == 100.0
    # Un proyecto limpio debe registrar score 0
    assert service.calculate_repository_score([]) == 0.0
