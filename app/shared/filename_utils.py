from pathlib import Path


def get_unique_report_path(base_dir: Path, filename: str) -> Path:
    """
    Busca si ya existe el archivo en el directorio objetivo. 
    De ser así, busca el siguiente entero disponible anexando '_N' al stem del archivo.

    Ejemplo:
      "report.xlsx" -> si existe -> "report_1.xlsx" -> si existe -> "report_2.xlsx"
    """
    target_path = base_dir / filename
    if not target_path.exists():
        return target_path

    stem = target_path.stem
    suffix = target_path.suffix

    counter = 1
    while True:
        candidate_name = f"{stem}_{counter}{suffix}"
        candidate_path = base_dir / candidate_name
        if not candidate_path.exists():
            return candidate_path
        counter += 1
