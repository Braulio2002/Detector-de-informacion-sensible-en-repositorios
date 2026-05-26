from abc import ABC, abstractmethod
from pathlib import Path
from app.domain.entities.scan_target import ScanTarget


class RepositoryReaderInterface(ABC):
    """Interfaz (Puerto) para descubrir repositorios locales y listar archivos a auditar."""

    @abstractmethod
    def scan_directories(self, base_dir: Path) -> list[ScanTarget]:
        """
        Escanea la carpeta de entrada descubriendo los proyectos o carpetas individuales.
        """
        pass

    @abstractmethod
    def get_candidate_files(self, target: ScanTarget, excluded_dirs: set[str], allowed_extensions: set[str]) -> list[Path]:
        """
        Devuelve la lista de archivos aptos para ser escaneados dentro de un target específico,
        aplicando los filtros de exclusión y extensiones permitidas.
        """
        pass
