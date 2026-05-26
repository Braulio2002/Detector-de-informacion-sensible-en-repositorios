from app.application.services.secret_pattern_detector_service import SecretPatternDetectorService
from app.domain.value_objects.secret_type import SecretType

def test_stripe_key_detection():
    """Valida la detección correcta de API keys de Stripe."""
    detector = SecretPatternDetectorService()
    line = 'stripe_key = "' + 'sk_live_' + '51NxExampleSecretValueABC123456"'
    findings = detector.detect_secrets(line)
    
    # Debe detectar la asignación e identificar la firma Stripe específica
    stripe_hits = [f for f in findings if f["tipo_secreto"] == SecretType.API_KEY]
    assert len(stripe_hits) >= 1
    assert stripe_hits[0]["evidencia"] == "sk_live_" + "51NxExampleSecretValueABC123456"
    assert "stripe" in stripe_hits[0]["descripcion"].lower()

def test_github_token_detection():
    """Valida la detección correcta de tokens PAT de GitHub."""
    detector = SecretPatternDetectorService()
    line = 'var token = "ghp_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"'
    findings = detector.detect_secrets(line)
    
    github_hits = [f for f in findings if "github" in f["descripcion"].lower()]
    assert len(github_hits) == 1
    assert github_hits[0]["evidencia"] == "ghp_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"

def test_database_url_detection():
    """Valida la extracción precisa del password en cadenas de conexión DB."""
    detector = SecretPatternDetectorService()
    line = 'const db = "postgresql://admin_user:PassRootSecured99!@localhost:5432/prod_db"'
    findings = detector.detect_secrets(line)
    
    db_hits = [f for f in findings if f["tipo_secreto"] == SecretType.DATABASE_URL]
    assert len(db_hits) >= 1
    assert db_hits[0]["evidencia"] == "PassRootSecured99!"
    assert "usuario: 'admin_user'" in db_hits[0]["descripcion"].lower()

def test_ignore_placeholders():
    """Garantiza que la asignación de valores de ejemplo no genere falsos positivos."""
    detector = SecretPatternDetectorService()
    lines = [
        'password = "<PASSWORD_PROD>"',
        'api_key = "YOUR_API_KEY"',
        'token = "todo"',
        'jwt_secret = "[su_contrasena]"'
    ]
    for line in lines:
        findings = detector.detect_secrets(line)
        assert len(findings) == 0
