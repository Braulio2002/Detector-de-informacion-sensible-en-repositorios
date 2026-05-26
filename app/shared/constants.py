import re

# Carpetas pesadas o irrelevantes a excluir por defecto
EXCLUDED_DIRS = {
    "node_modules",
    "vendor",
    ".venv",
    "venv",
    "__pycache__",
    "dist",
    "build",
    "coverage",
    ".next",
    ".nuxt",
    ".cache",
    "target",
    "bin",
    "obj",
    ".idea",
    ".vscode",
    ".git",
    "storage/logs"
}

# Extensiones de archivos de texto y configuración permitidos para análisis
ALLOWED_EXTENSIONS = {
    ".env",
    ".local",
    ".production",
    ".development",
    ".json",
    ".yaml",
    ".yml",
    ".toml",
    ".ini",
    ".conf",
    ".config",
    ".xml",
    ".txt",
    ".md",
    ".sql",
    ".py",
    ".js",
    ".ts",
    ".php",
    ".java",
    ".cs",
    ".go",
    ".rb",
    ".sh",
    ".ps1",
    ".dockerfile",
    "Dockerfile",
    ".pem",
    ".key",
    "package.json",
    "composer.json",
    "settings.py",
    "application.properties",
    "application.yml"
}

# Nombres de archivos sensibles a detectar directamente por nombre
SENSITIVE_FILENAMES = {
    ".env",
    "id_rsa",
    "id_dsa",
    "id_ecdsa",
    "id_ed25519",
    "private_key.pem",
    "key.pem",
    "cert.pem",
    "credentials.json",
    "service-account.json",
    "firebase-adminsdk.json",
    "google-credentials.json",
    "aws_credentials",
    "kubeconfig",
    "config.json",
    "secrets.json"
}

# Patrones Regex de Detección de Secretos
SECRET_PATTERNS = {
    # 1. Bloques de llaves privadas
    "PRIVATE_KEY_BLOCK": re.compile(
        r"-----BEGIN (RSA |OPENSSH |EC )?PRIVATE KEY-----", re.IGNORECASE
    ),

    # 2. Credenciales y variables hardcodeadas comunes
    "HARDCODED_ASSIGNMENT": re.compile(
        r"(?:password|passwd|pwd|secret|token|access_token|refresh_token|api_key|apikey|"
        r"private_key|client_secret|database_url|db_password|db_user|smtp_password|"
        r"jwt_secret|encryption_key|aws_access_key_id|aws_secret_access_key|github_token|"
        r"gitlab_token|slack_token|stripe_secret|paypal_secret|firebase_key)"
        r"\s*[:=]\s*['\"]([^'\"\s]{4,100})['\"]", re.IGNORECASE
    ),

    # 3. Cabeceras de Autorización (Authorization: Bearer ..., Basic ...)
    "AUTH_HEADER": re.compile(
        r"Authorization\s*:\s*(?:Bearer|Basic)\s+([a-zA-Z0-9_.+=/-]{6,150})", re.IGNORECASE
    ),

    # 4. Patrones de Tokens específicos
    "STRIPE_API_KEY": re.compile(
        r"\b(sk_live_[0-9a-zA-Z]{24,60})\b"
    ),
    "SLACK_TOKEN": re.compile(
        r"\b(xoxb-[0-9]{10,13}-[a-zA-Z0-9]{24})\b"
    ),
    "GITHUB_TOKEN": re.compile(
        r"\b((?:ghp|gho|ghu|ghs|ghr)_[a-zA-Z0-9]{36,40})\b"
    ),
    "AWS_KEY_ID": re.compile(
        r"\b((?:AKIA|ASCA|AOIS)[A-Z0-9]{16})\b"
    ),
    "GOOGLE_API_KEY": re.compile(
        r"\b(AIzaSy[a-zA-Z0-9_\-]{33})\b"
    ),

    # 5. Cadenas de conexión (PostgreSQL, MySQL, MongoDB, Redis, etc.)
    "CONNECTION_STRING": re.compile(
        r"\b(?:postgres|postgresql|mysql|mongodb|redis|mssql|oracle|smtp|ftp|sftp):\/\/"
        r"([^:\s@]+):([^@\s]+)@([^:\s/]+)(?::\d+)?(?:\/[^\s?]*)?", re.IGNORECASE
    )
}

# Recomendaciones Base por Tipo de Secreto
REMEDIATION_BASE = {
    "ENV_FILE": (
        "Mover este archivo fuera del repositorio y agregarlo inmediatamente al archivo .gitignore. "
        "Si contiene credenciales productivas, rotarlas de inmediato."
    ),
    "API_KEY": (
        "Rotar y revocar la API Key expuesta. "
        "Trasladar este secreto a variables de entorno administradas por el entorno ejecutor o un gestor de secretos seguro."
    ),
    "TOKEN": (
        "Revocar este token de inmediato para denegar el acceso. "
        "Utilizar gestores de secretos (como AWS Secrets Manager, HashiCorp Vault o Azure Key Vault) para su almacenamiento y consumo."
    ),
    "PASSWORD": (
        "Cambiar y robustecer la contraseña expuesta. "
        "Evitar hardcodear credenciales en código fuente; en su lugar, leerlas desde variables de entorno seguras."
    ),
    "PRIVATE_KEY": (
        "Revocar la llave privada afectada y regenerar el par de llaves (pública/privada). "
        "No almacenar llaves criptográficas en texto plano en el repositorio."
    ),
    "DATABASE_URL": (
        "Cambiar las credenciales expuestas del motor de la base de datos de inmediato. "
        "Configurar el acceso a la base de datos usando variables de entorno o roles de red sin contraseñas estáticas en el código."
    ),
    "CLOUD_CREDENTIAL": (
        "Desactivar inmediatamente las llaves expuestas del proveedor cloud y auditar logs de acceso para descartar intrusiones. "
        "Aplicar el principio de privilegios mínimos a las nuevas credenciales generadas."
    ),
    "JWT_SECRET": (
        "Rotar la firma JWT_SECRET de inmediato para evitar la falsificación de tokens de sesión. "
        "Externalizar esta variable en configuraciones inyectadas de forma segura."
    ),
    "CERTIFICATE": (
        "Revocar y reemitir el certificado afectado. Asegurar que las llaves privadas nunca se expongan en el empaque del software."
    ),
    "HIGH_ENTROPY_STRING": (
        "Verificar si la cadena de alta entropía corresponde a un secreto real (como una clave de cifrado o firma API). "
        "De ser así, rotarla y externalizarla de forma segura."
    ),
    "UNKNOWN_SECRET": (
        "Investigar la cadena sospechosa. Si corresponde a un secreto real, revocarlo, rotarlo y migrarlo a variables de entorno."
    )
}
