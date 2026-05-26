from pathlib import Path
from app.application.services.file_filter_service import FileFilterService

def test_exclude_directories(tmp_path):
    """Garantiza la omisión estricta de carpetas pesadas (e.g. node_modules, .venv)."""
    service = FileFilterService()
    
    # Crear carpeta node_modules simulada
    excluded_file = tmp_path / "node_modules" / "lodash" / "index.js"
    excluded_file.parent.mkdir(parents=True, exist_ok=True)
    excluded_file.write_text("const lodash = {};")

    allowed_file = tmp_path / "src" / "index.js"
    allowed_file.parent.mkdir(parents=True, exist_ok=True)
    allowed_file.write_text("console.log('src');")

    excluded_dirs = {"node_modules", ".venv"}
    allowed_exts = {".js"}

    assert service.should_analyze(excluded_file, excluded_dirs, allowed_exts, 1024) is False
    assert service.should_analyze(allowed_file, excluded_dirs, allowed_exts, 1024) is True

def test_max_file_size(tmp_path):
    """Comprueba que se ignoren archivos que sobrepasen el tamaño máximo especificado."""
    service = FileFilterService()
    large_file = tmp_path / "data.json"
    large_file.write_text("a" * 2000)  # 2000 bytes

    excluded_dirs = set()
    allowed_exts = {".json"}

    # Analizable si max_size es 5000
    assert service.should_analyze(large_file, excluded_dirs, allowed_exts, 5000) is True
    # Ignorado si max_size es 1000
    assert service.should_analyze(large_file, excluded_dirs, allowed_exts, 1000) is False

def test_binary_heuristics(tmp_path):
    """Valida la detección e ignorancia de archivos binarios usando bytes nulos."""
    service = FileFilterService()
    
    # Archivo de texto legítimo
    txt_file = tmp_path / "info.txt"
    txt_file.write_text("Este es un archivo de texto con palabras comunes.")

    # Archivo binario simulado (contiene byte nulo al inicio)
    bin_file = tmp_path / "binary.txt"
    bin_file.write_bytes(b"\x00\x01\x02PNG\r\n\x1a\n")

    excluded_dirs = set()
    allowed_exts = {".txt"}

    assert service.should_analyze(txt_file, excluded_dirs, allowed_exts, 5000) is True
    assert service.should_analyze(bin_file, excluded_dirs, allowed_exts, 5000) is False
