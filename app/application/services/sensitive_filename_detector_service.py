from pathlib import Path
from typing import Optional, Dict, Any
from app.shared.constants import SENSITIVE_FILENAMES
from app.domain.value_objects.secret_type import SecretType


class SensitiveFilenameDetectorService:
    """
    Servicio encargado de descubrir e identificar archivos sensibles expuestos 
    basándose exclusivamente en coincidencia de nombres exactos y patrones de extensión.
    """

    def detect_sensitive_filename(self, file_path: Path) -> Optional[Dict[str, Any]]:
        """
        Evalúa el nombre de un archivo.
        Si se identifica como sensible, devuelve una clasificación y descripción del riesgo.
        De lo contrario, devuelve None.
        """
        name = file_path.name
        name_lower = name.lower()

        # 1. Detectar archivos de variables de entorno (.env, .env.local, etc.)
        if name_lower.startswith(".env"):
            return {
                "tipo_secreto": SecretType.ENV_FILE,
                "descripcion": f"Archivo de variables de entorno expuesto en la estructura del proyecto ({name})."
            }

        # 2. Detectar nombres de llaves o credenciales exactas predefinidas
        if name in SENSITIVE_FILENAMES or name_lower in SENSITIVE_FILENAMES:
            tipo = SecretType.UNKNOWN_SECRET
            descripcion = f"Archivo de configuración o recurso sensible expuesto por nombre: {name}"

            if name_lower.startswith("id_") or "private_key" in name_lower or ("key" in name_lower and name_lower.endswith(".pem")):
                tipo = SecretType.PRIVATE_KEY
                descripcion = f"Archivo que aparenta ser una llave privada criptográfica de acceso (SSH/SSL): {name}"
            elif "cert" in name_lower or name_lower.endswith(".pem") or name_lower.endswith(".crt"):
                tipo = SecretType.CERTIFICATE
                descripcion = f"Archivo de certificado digital o llave pública expuesto: {name}"
            elif name_lower in ["credentials.json", "service-account.json", "firebase-adminsdk.json", "google-credentials.json"]:
                tipo = SecretType.CLOUD_CREDENTIAL
                descripcion = f"Archivo JSON expuesto de credenciales de cuenta de servicio de nube (GCP/Firebase): {name}"
            elif name_lower in ["aws_credentials", "aws-credentials", "kubeconfig"]:
                tipo = SecretType.CLOUD_CREDENTIAL
                descripcion = f"Archivo de credenciales o configuración directa de infraestructura de nube (AWS/Kubernetes): {name}"
            elif "secret" in name_lower or "credentials" in name_lower:
                tipo = SecretType.ENV_FILE
                descripcion = f"Archivo contenedor de credenciales o secretos locales expuesto: {name}"
            elif "config" in name_lower and name_lower.endswith(".json"):
                tipo = SecretType.ENV_FILE
                descripcion = f"Archivo JSON de configuración potencialmente sensible expuesto: {name}"

            return {
                "tipo_secreto": tipo,
                "descripcion": descripcion
            }

        return None
