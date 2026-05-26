from app.application.services.masking_service import MaskingService

def test_mask_short_secrets():
    """Garantiza la ocultación total para contraseñas u objetos cortos (longitud <= 8)."""
    service = MaskingService()
    assert service.mask("12345") == "********"
    assert service.mask("root") == "********"
    assert service.mask("   pwd   ") == "********"  # Sanitización intermedia

def test_mask_stripe_key_preserves_prefix():
    """Valida que claves específicas de Stripe conserven el prefijo visible para auditoría."""
    service = MaskingService()
    secret = "sk_live_" + "51NxExampleSecretValueABC123456"
    
    masked = service.mask(secret)
    assert masked.startswith("sk_live_51N")
    assert masked.endswith("3456")
    assert "***************" in masked
    # Asegura que el valor confidencial central no se fugue en absoluto
    assert "ExampleSecretValue" not in masked

def test_mask_generic_long_tokens():
    """Valida el enmascaramiento seguro para tokens extensos sin prefijos explícitos."""
    service = MaskingService()
    secret = "ghp_secureToken1234567890abcdefghijklmnopqrst"
    
    masked = service.mask(secret)
    assert masked.startswith("ghp_sec")
    assert masked.endswith("qrst")
    assert "***************" in masked

def test_mask_empty_or_none():
    """Valida la robustez del servicio con valores nulos o vacíos."""
    service = MaskingService()
    assert service.mask("") == ""
    assert service.mask(None) == ""
