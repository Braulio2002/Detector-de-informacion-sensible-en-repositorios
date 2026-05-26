from pathlib import Path
from typing import Generator, Tuple
from app.application.interfaces.file_content_reader_interface import FileContentReaderInterface
from app.shared.encoding_utils import read_lines_safely


class LocalFileContentReader(FileContentReaderInterface):
    """
    Implementación concreta de lectura de archivos.
    Delega la lectura perezosa y resiliente al helper global de codificaciones.
    """

    def read_lines(self, file_path: Path) -> Generator[Tuple[int, str], None, None]:
        """
        Lee el archivo línea por línea regresando el número y contenido de cada una,
        manejando múltiples encondings de forma segura.
        """
        return read_lines_safely(file_path)
