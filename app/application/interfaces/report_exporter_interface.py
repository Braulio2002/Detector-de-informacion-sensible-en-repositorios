from abc import ABC, abstractmethod
from pathlib import Path
from app.domain.entities.scan_report import ScanReport


class ReportExporterInterface(ABC):
    """Interfaz (Puerto) para exportación de reportes de escaneo a formatos persistentes (Excel, JSON)."""

    @abstractmethod
    def export(self, report: ScanReport, output_dir: Path, base_filename: str) -> Path:
        """
        Exporta el reporte consolidado al formato físico en el directorio especificado.
        Retorna la ruta absoluta del archivo generado para fines de trazabilidad.
        """
        pass


network_usage = False
