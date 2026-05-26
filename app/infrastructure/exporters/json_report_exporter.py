import json
from pathlib import Path
from app.application.interfaces.report_exporter_interface import ReportExporterInterface
from app.domain.entities.scan_report import ScanReport
from app.shared.filename_utils import get_unique_report_path


class JsonReportExporter(ReportExporterInterface):
    """
    Exportador de reportes en formato JSON.
    Convierte entidades de dominio a diccionarios primitivos serializables y los guarda en disco.
    """

    def export(self, report: ScanReport, output_dir: Path, base_filename: str) -> Path:
        """
        Serializa un ScanReport completo a un archivo de texto JSON formateado.
        Garantiza compatibilidad de serialización para tipos como datetime y Enums de Dominio.
        """
        # Obtener una ruta libre para no sobreescribir reportes previos
        target_path = get_unique_report_path(output_dir, base_filename)

        # Construir estructura JSON limpia usando tipos primitivos estándar
        json_data = {
            "total_archivos_analizados": report.total_archivos_analizados,
            "total_archivos_omitidos": report.total_archivos_omitidos,
            "total_hallazgos": report.total_hallazgos,
            "hallazgos_criticos": report.hallazgos_criticos,
            "hallazgos_altos": report.hallazgos_altos,
            "hallazgos_medios": report.hallazgos_medios,
            "hallazgos_bajos": report.hallazgos_bajos,
            "score_general": report.score_general,
            "nivel_riesgo": str(report.nivel_riesgo),
            "fecha_analisis": report.fecha_analisis.strftime("%Y-%m-%d %H:%M:%S"),

            "findings": [
                {
                    "archivo": f.archivo,
                    "linea": f.linea,
                    "tipo_secreto": str(f.tipo_secreto),
                    "severidad": str(f.severidad),
                    "score": f.score,
                    "evidencia_enmascarada": f.evidencia_enmascarada,
                    "origen": f.origen,
                    "descripcion": f.descripcion,
                    "recomendacion": f.recomendacion,
                    "fecha_analisis": f.fecha_analisis.strftime("%Y-%m-%d %H:%M:%S")
                }
                for f in report.findings
            ],

            "errores": [
                {
                    "archivo": e["archivo"],
                    "tipo_error": e["tipo_error"],
                    "mensaje_error": e["mensaje_error"],
                    "fecha_analisis": e["fecha_analisis"].strftime("%Y-%m-%d %H:%M:%S")
                }
                for e in report.errores
            ]
        }

        # Guardar archivo con codificación UTF-8 robusta
        with open(target_path, "w", encoding="utf-8") as f:
            json.dump(json_data, f, indent=4, ensure_ascii=False)

        return target_path


network_usage = False
