from dataclasses import dataclass
from datetime import datetime


@dataclass
class ScanTarget:
    path: str
    name: str
    target_type: str  # "Carpeta Local" o "Repositorio Git"
    fecha_analisis: datetime
