import pandas as pd
from pathlib import Path
from app.application.interfaces.report_exporter_interface import ReportExporterInterface
from app.domain.entities.scan_report import ScanReport
from app.shared.filename_utils import get_unique_report_path


class ExcelReportExporter(ReportExporterInterface):
    """
    Exportador de reportes en formato Microsoft Excel (.xlsx).
    Utiliza pandas y openpyxl para crear múltiples pestañas estructuradas de hallazgos.
    """

    def export(self, report: ScanReport, output_dir: Path, base_filename: str) -> Path:
        """
        Genera el libro Excel de auditoría consolidado conteniendo las 5 hojas requeridas:
          - Hoja 1: Resumen
          - Hoja 2: Hallazgos (líneas con credenciales expuestas)
          - Hoja 3: Archivos Sensibles (vulnerabilidades por nombre de archivo)
          - Hoja 4: Recomendaciones (priorizadas por severidad)
          - Hoja 5: Errores (fallas de lectura y logs de ejecución)
        """
        # Calcular la ruta de reporte incremental para no sobreescribir auditorías previas
        target_path = get_unique_report_path(output_dir, base_filename)

        # Deducción del identificador del proyecto
        project_label = base_filename.replace(".xlsx", "").replace(
            "sensitive_info_report", "").strip("_ ")
        if not project_label:
            project_label = "Proyecto_Analizado"

        # ----------------------------------------------------
        # 1. HOJA 1: RESUMEN
        # ----------------------------------------------------
        resumen_data = {
            "repositorio": [project_label],
            "total_archivos_analizados": [report.total_archivos_analizados],
            "total_archivos_omitidos": [report.total_archivos_omitidos],
            "total_hallazgos": [report.total_hallazgos],
            "hallazgos_criticos": [report.hallazgos_criticos],
            "hallazgos_altos": [report.hallazgos_altos],
            "hallazgos_medios": [report.hallazgos_medios],
            "hallazgos_bajos": [report.hallazgos_bajos],
            "score_general": [report.score_general],
            "nivel_riesgo": [str(report.nivel_riesgo)],
            "fecha_analisis": [report.fecha_analisis.strftime("%Y-%m-%d %H:%M:%S")]
        }
        df_resumen = pd.DataFrame(resumen_data)

        # ----------------------------------------------------
        # 2. HOJA 2: HALLAZGOS & HOJA 3: ARCHIVOS SENSIBLES & HOJA 4: RECOMENDACIONES
        # ----------------------------------------------------
        hallazgos_list = []
        sensibles_list = []
        recomendaciones_list = []

        for f in report.findings:
            # Los hallazgos con linea > 0 o de origen Git son vulnerabilidades de contenido
            if f.linea > 0 or f.origen == "git_history":
                hallazgos_list.append({
                    "repositorio": project_label,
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
                })
            else:
                # Los hallazgos con linea == 0 corresponden a archivos sensibles descubiertos por nombre (.env, etc.)
                sensibles_list.append({
                    "repositorio": project_label,
                    "archivo": f.archivo,
                    "tipo_archivo_sensible": str(f.tipo_secreto),
                    "severidad": str(f.severidad),
                    "recomendacion": f.recomendacion
                })

            # Todas las exposiciones generan una recomendación específica
            recomendaciones_list.append({
                "repositorio": project_label,
                "prioridad": str(f.severidad),
                "problema": f.descripcion,
                "recomendacion": f.recomendacion
            })

        # Conversión a DataFrames asegurando columnas de salida requeridas si la lista está vacía
        df_hallazgos = pd.DataFrame(hallazgos_list)
        if df_hallazgos.empty:
            df_hallazgos = pd.DataFrame(columns=[
                "repositorio", "archivo", "linea", "tipo_secreto", "severidad",
                "score", "evidencia_enmascarada", "origen", "descripcion",
                "recomendacion", "fecha_analisis"
            ])

        df_sensibles = pd.DataFrame(sensibles_list)
        if df_sensibles.empty:
            df_sensibles = pd.DataFrame(columns=[
                "repositorio", "archivo", "tipo_archivo_sensible", "severidad", "recomendacion"
            ])

        df_recomendaciones = pd.DataFrame(recomendaciones_list)
        if df_recomendaciones.empty:
            df_recomendaciones = pd.DataFrame(columns=[
                "repositorio", "prioridad", "problema", "recomendacion"
            ])

        # ----------------------------------------------------
        # 5. HOJA 5: ERRORES
        # ----------------------------------------------------
        errores_list = []
        for e in report.errores:
            errores_list.append({
                "repositorio": project_label,
                "archivo": e["archivo"],
                "tipo_error": e["tipo_error"],
                "mensaje_error": e["mensaje_error"],
                "fecha_analisis": e["fecha_analisis"].strftime("%Y-%m-%d %H:%M:%S")
            })

        df_errores = pd.DataFrame(errores_list)
        if df_errores.empty:
            df_errores = pd.DataFrame(columns=[
                "repositorio", "archivo", "tipo_error", "mensaje_error", "fecha_analisis"
            ])

        # Escribir el libro Excel completo de forma no destructiva
        with pd.ExcelWriter(target_path, engine="openpyxl") as writer:
            df_resumen.to_excel(writer, sheet_name="Resumen", index=False)
            df_hallazgos.to_excel(writer, sheet_name="Hallazgos", index=False)
            df_sensibles.to_excel(
                writer, sheet_name="Archivos Sensibles", index=False)
            df_recomendaciones.to_excel(
                writer, sheet_name="Recomendaciones", index=False)
            df_errores.to_excel(writer, sheet_name="Errores", index=False)

        return target_path
