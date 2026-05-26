from pathlib import Path

# Directorios base del proyecto
# Utiliza rutas relativas que se resuelven en tiempo de ejecución
BASE_DIR = Path(__file__).resolve().parent.parent.parent
DATOS_ENTRADA_DIR = BASE_DIR / "datos_entrada"
DATOS_SALIDA_DIR = BASE_DIR / "datos_salida"

# Configuración de límites y exclusiones de análisis
MAX_FILE_SIZE_BYTES = 5 * 1024 * 1024  # 5 Megabytes por defecto

# Configuración de análisis de entropía de Shannon
ENTROPY_THRESHOLD = 4.3
MIN_ENTROPY_WORD_LEN = 6

# Configuración del escaneo de Git local
GIT_HISTORY_ENABLED = True

# Nombre base de reportes
REPORT_EXCEL_BASE_NAME = "sensitive_info_report.xlsx"
REPORT_JSON_BASE_NAME = "sensitive_info_report.json"
