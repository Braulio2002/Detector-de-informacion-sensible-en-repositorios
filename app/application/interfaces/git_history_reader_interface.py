from abc import ABC, abstractmethod
from pathlib import Path
from typing import Generator, Tuple


class GitHistoryReaderInterface(ABC):
    """Interfaz (Puerto) para inspección segura del historial de commits local en Git."""

    @abstractmethod
    def is_git_repository(self, repo_path: Path) -> bool:
        """
        Determina si un directorio local es un repositorio Git válido.
        """
        pass

    @abstractmethod
    def read_history(self, repo_path: Path) -> Generator[Tuple[str, str, int, str], None, None]:
        """
        Escanear commits locales. Retorna un generador que produce tuplas de:
        (commit_hash, archivo_afectado, linea_numero_aprox, contenido_linea_agregada)
        """
        pass
