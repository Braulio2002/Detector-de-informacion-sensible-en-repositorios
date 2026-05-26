from abc import ABC, abstractmethod
from pathlib import Path
from typing import Generator, Tuple


class FileContentReaderInterface(ABC):
    """Interfaz (Puerto) para lectura de contenidos de archivos línea por línea de forma resiliente."""

    @abstractmethod
    def read_lines(self, file_path: Path) -> Generator[Tuple[int, str], None, None]:
        """
        Lee el archivo especificado en streaming perezoso, emitiendo el número de línea y
        su contenido en formato string.
        """
        pass
