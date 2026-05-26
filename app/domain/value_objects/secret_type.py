from enum import Enum


class SecretType(Enum):
    ENV_FILE = "Archivo .env"
    API_KEY = "API Key"
    TOKEN = "Token de Acceso"
    PASSWORD = "Password Hardcodeada"
    PRIVATE_KEY = "Llave Privada"
    DATABASE_URL = "Cadena de Conexión DB"
    CLOUD_CREDENTIAL = "Credencial Cloud"
    JWT_SECRET = "Secreto JWT"
    CERTIFICATE = "Certificado / Llave Pública"
    HIGH_ENTROPY_STRING = "Cadena de Alta Entropía"
    UNKNOWN_SECRET = "Secreto Sospechoso"

    def __str__(self) -> str:
        return self.value
