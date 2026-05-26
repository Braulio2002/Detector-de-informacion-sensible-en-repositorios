from datetime import datetime
from pathlib import Path
from typing import List
from app.application.interfaces.repository_reader_interface import RepositoryReaderInterface
from app.domain.entities.scan_target import ScanTarget


class LocalRepositoryReader(RepositoryReaderInterface):
    """
    Implementación del lector de directorios locales.
    Busca carpetas dentro del directorio de entrada y extrae sus archivos recursivamente.
    """

    def scan_directories(self, base_dir: Path) -> List[ScanTarget]:
        """
        Escanea datos_entrada/ detectando carpetas que representan proyectos a auditar.
        Clasifica cada carpeta como 'Repositorio Git' o 'Carpeta Local' basándose en la
        presencia de un directorio .git/ secundario.
        """
        targets: List[ScanTarget] = []
        if not base_dir.exists() or not base_dir.is_dir():
            return targets

        for entry in base_dir.iterdir():
            if entry.is_dir() and not entry.name.startswith("."):
                is_git = (entry / ".git").exists()
                targets.append(ScanTarget(
                    path=str(entry.resolve()),
                    name=entry.name,
                    target_type="Repositorio Git" if is_git else "Carpeta Local",
                    fecha_analisis=datetime.now()
                ))
        return targets

    def get_candidate_files(self, target: ScanTarget, excluded_dirs: set[str], allowed_extensions: set[str]) -> List[Path]:
        """
        Lista recursivamente todos los archivos de un target específico, omitiendo
        directorios pesados definidos en la exclusión para evitar overflows.
        """
        target_path = Path(target.path)
        candidate_files: List[Path] = []

        def traverse(current_path: Path):
            try:
                for entry in current_path.iterdir():
                    if entry.is_dir():
                        # Si el nombre de la carpeta coincide con exclusiones, omitirla por completo
                        if entry.name in excluded_dirs:
                            continue
                        traverse(entry)
                    elif entry.is_file():
                        candidate_files.append(entry)
            except OSError:
                # Resiliencia: si no hay permisos de lectura en subcarpetas del repo analizado,
                # omitir de forma segura para no colapsar la auditoría
                pass

        traverse(target_path)
        return candidate_files
