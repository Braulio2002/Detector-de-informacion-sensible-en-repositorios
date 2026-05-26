from typing import List, Dict, Any, Tuple
from app.shared.constants import SECRET_PATTERNS
from app.domain.value_objects.secret_type import SecretType


class SecretPatternDetectorService:
    """
    Servicio encargado de aplicar expresiones regulares para detectar patrones 
    específicos de tokens de servicios conocidos, llaves privadas y credenciales asignadas.
    """

    def detect_secrets(self, line_content: str) -> List[Dict[str, Any]]:
        """
        Analiza una línea de código fuente o configuración.
        Retorna un listado de hallazgos estructurados con el tipo, evidencia cruda y descripción.

        Refactorizado para mantener una Complejidad Cognitiva mínima (< 5) mediante delegación.
        """
        findings: List[Dict[str, Any]] = []

        self._detect_specific_tokens(line_content, findings)
        self._detect_connection_strings(line_content, findings)
        self._detect_hardcoded_assignments(line_content, findings)

        return findings

    def _detect_specific_tokens(self, line_content: str, findings: List[Dict[str, Any]]) -> None:
        """Busca firmas fijas de servicios de terceros y llaves privadas en la línea."""
        # 1. Bloques de Llaves Privadas
        if SECRET_PATTERNS["PRIVATE_KEY_BLOCK"].search(line_content):
            findings.append({
                "tipo_secreto": SecretType.PRIVATE_KEY,
                "evidencia": "-----BEGIN PRIVATE KEY-----",
                "descripcion": "Inicio de bloque de llave privada criptográfica expuesta."
            })

        # 2. Token de Stripe
        stripe_match = SECRET_PATTERNS["STRIPE_API_KEY"].search(line_content)
        if stripe_match:
            findings.append({
                "tipo_secreto": SecretType.API_KEY,
                "evidencia": stripe_match.group(1),
                "descripcion": "API Key de Stripe de entorno productivo expuesta."
            })

        # 3. Token de Slack
        slack_match = SECRET_PATTERNS["SLACK_TOKEN"].search(line_content)
        if slack_match:
            findings.append({
                "tipo_secreto": SecretType.TOKEN,
                "evidencia": slack_match.group(1),
                "descripcion": "Token de autenticación de Slack expuesto."
            })

        # 4. Token de GitHub
        github_match = SECRET_PATTERNS["GITHUB_TOKEN"].search(line_content)
        if github_match:
            findings.append({
                "tipo_secreto": SecretType.TOKEN,
                "evidencia": github_match.group(1),
                "descripcion": "Token de Acceso Personal (PAT) de GitHub expuesto."
            })

        # 5. ID de Llaves de AWS
        aws_match = SECRET_PATTERNS["AWS_KEY_ID"].search(line_content)
        if aws_match:
            findings.append({
                "tipo_secreto": SecretType.CLOUD_CREDENTIAL,
                "evidencia": aws_match.group(1),
                "descripcion": "ID de Llave de Acceso AWS (Access Key ID) expuesto."
            })

        # 6. Llaves API de Google Cloud / Firebase
        google_match = SECRET_PATTERNS["GOOGLE_API_KEY"].search(line_content)
        if google_match:
            findings.append({
                "tipo_secreto": SecretType.API_KEY,
                "evidencia": google_match.group(1),
                "descripcion": "API Key de Google Cloud Platform o Firebase expuesta."
            })

    def _detect_connection_strings(self, line_content: str, findings: List[Dict[str, Any]]) -> None:
        """Busca URLs de conexión a base de datos y cabeceras de autorización HTTP."""
        # 7. Cadenas de conexión a base de datos (con usuario:password)
        conn_match = SECRET_PATTERNS["CONNECTION_STRING"].search(line_content)
        if conn_match:
            db_pass = conn_match.group(2)
            db_user = conn_match.group(1)
            findings.append({
                "tipo_secreto": SecretType.DATABASE_URL,
                "evidencia": db_pass,
                "descripcion": f"Cadena de conexión de base de datos con contraseña expuesta (Usuario: '{db_user}')."
            })

        # 9. Cabecera de autorización (ej. Authorization: Bearer xxxx)
        auth_match = SECRET_PATTERNS["AUTH_HEADER"].search(line_content)
        if auth_match:
            findings.append({
                "tipo_secreto": SecretType.TOKEN,
                "evidencia": auth_match.group(1),
                "descripcion": "Cabecera estática de autorización HTTP (Basic/Bearer) expuesta."
            })

    def _detect_hardcoded_assignments(self, line_content: str, findings: List[Dict[str, Any]]) -> None:
        """Analiza asignaciones variables directas evaluando placeholders de desarrollo."""
        # 8. Asignación de credenciales hardcodeadas (ej: password = "xxx")
        hardcoded_match = SECRET_PATTERNS["HARDCODED_ASSIGNMENT"].search(
            line_content)
        if not hardcoded_match:
            return

        raw_value = hardcoded_match.group(1).strip()

        # Lista de marcadores genéricos de ejemplo
        placeholders = {
            "placeholder", "todo", "your_password", "my_password", "your_secret",
            "dummy", "admin123", "password123", "secret123", "temp", "changeme",
            "your_jwt_secret", "su_contrasena", "contrasenia", "contraseña", "db_pass",
            "your_api_key", "your_token"
        }

        is_placeholder = (
            raw_value.lower() in placeholders or
            (raw_value.startswith("<") and raw_value.endswith(">")) or
            (raw_value.startswith("[") and raw_value.endswith("]"))
        )

        if is_placeholder:
            return

        matched_var = hardcoded_match.group(0).lower()
        tipo, desc = self._determine_assignment_type(matched_var)

        findings.append({
            "tipo_secreto": tipo,
            "evidencia": raw_value,
            "descripcion": desc
        })

    def _determine_assignment_type(self, matched_var: str) -> Tuple[SecretType, str]:
        """Clasifica el tipo de secreto y la descripción basándose en la semántica de la variable."""
        tipo = SecretType.UNKNOWN_SECRET
        desc = "Asignación sospechosa de credencial en variable hardcodeada."

        if "password" in matched_var or "passwd" in matched_var or "pwd" in matched_var:
            tipo = SecretType.PASSWORD
            desc = "Contraseña hardcodeada expuesta en código fuente."
        elif "jwt" in matched_var:
            tipo = SecretType.JWT_SECRET
            desc = "Clave secreta JWT hardcodeada expuesta."
        elif "api_key" in matched_var or "apikey" in matched_var:
            tipo = SecretType.API_KEY
            desc = "API Key asignada estáticamente en el código."
        elif "token" in matched_var:
            tipo = SecretType.TOKEN
            desc = "Token de sesión o de acceso asignado estáticamente."
        elif "aws" in matched_var:
            tipo = SecretType.CLOUD_CREDENTIAL
            desc = "Credencial de infraestructura AWS hardcodeada."
        elif "connection" in matched_var or "db_" in matched_var or "database" in matched_var:
            tipo = SecretType.DATABASE_URL
            desc = "Parámetro o cadena de base de datos asignado en código."

        return tipo, desc
