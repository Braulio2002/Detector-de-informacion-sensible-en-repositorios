from pathlib import Path


class FileFilterService:
    """Servicio encargado de arbitrar si un archivo califica para el análisis de seguridad."""

    def should_analyze(self, file_path: Path, excluded_dirs: set[str], allowed_extensions: set[str], max_size_bytes: int) -> bool:
        """
        Aplica filtros de directorios excluidos, tamaño máximo, extensiones autorizadas
        e inspección de firma binaria para determinar la viabilidad del escaneo.
        """
        # 1. Comprobar si reside en alguna carpeta excluida
        for part in file_path.parts:
            if part in excluded_dirs:
                return False

        # 2. Comprobar que no sea un marcador gitkeep
        if file_path.name == ".gitkeep":
            return False

        # 3. Validar existencia y tamaño del archivo
        try:
            if not file_path.is_file():
                return False
            if file_path.stat().st_size > max_size_bytes:
                return False
        except OSError:
            return False

        # 4. Comprobar si la extensión o el nombre exacto está permitido
        ext = file_path.suffix.lower()
        name = file_path.name

        # Importar de constantes compartidas para verificar excepciones de archivos críticos
        from app.shared.constants import SENSITIVE_FILENAMES

        # Permitir si el archivo tiene una extensión en la lista, si su nombre exacto coincide
        # o si es un archivo de alta sensibilidad conocido por defecto
        is_valid_type = (
            ext in allowed_extensions or
            name in allowed_extensions or
            name in SENSITIVE_FILENAMES or
            name.lower() in SENSITIVE_FILENAMES
        )
        if not is_valid_type:
            return False

        # 5. Comprobar heurística de archivos binarios (presencia de byte nulo en la cabecera)
        try:
            with open(file_path, "rb") as f:
                chunk = f.read(1024)
                if b"\x00" in chunk:
                    return False
        except OSError:
            return False

        return True
