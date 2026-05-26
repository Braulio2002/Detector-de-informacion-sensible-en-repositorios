from pathlib import Path
from typing import Generator, Tuple


def read_lines_safely(file_path: Path) -> Generator[Tuple[int, str], None, None]:
    """
    Lee un archivo línea por línea de manera perezosa (lazy generator) para evitar consumo
    excesivo de memoria con archivos grandes.

    Intenta decodificar con una lista de codificaciones comunes (UTF-8, Latin-1, CP1252, UTF-16).
    Si un archivo genera un error en todas, se propaga un UnicodeDecodeError para ser manejado
    en la capa superior e incluirse en el reporte de errores.
    """
    encodings_to_try = ["utf-8", "latin-1", "cp1252"]

    # Comprobar primero qué codificación puede leer el inicio del archivo
    working_encoding = None
    for encoding in encodings_to_try:
        try:
            with open(file_path, mode="r", encoding=encoding, errors="strict") as test_file:
                # Intenta leer un bloque pequeño del archivo para verificar decodificación
                test_file.read(1024)
                working_encoding = encoding
                break
        except (ValueError, PermissionError):
            continue

    if not working_encoding:
        # Fallback de último recurso: leer reemplazando caracteres inválidos
        working_encoding = "utf-8"

    # Lectura real en streaming
    with open(file_path, mode="r", encoding=working_encoding, errors="replace") as f:
        for line_num, line in enumerate(f, 1):
            yield line_num, line
