from datetime import datetime
from pathlib import Path
from typing import List, Dict, Any, Tuple

# Entidades y Value Objects de Dominio
from app.domain.entities.scan_target import ScanTarget
from app.domain.entities.secret_finding import SecretFinding
from app.domain.entities.scan_report import ScanReport
from app.domain.value_objects.secret_type import SecretType
from app.domain.value_objects.finding_severity import FindingSeverity
from app.domain.value_objects.risk_level import RiskLevel
from app.domain.exceptions.domain_exceptions import ScanException

# Interfaces (Puertos) de Aplicación
from app.application.interfaces.repository_reader_interface import RepositoryReaderInterface
from app.application.interfaces.file_content_reader_interface import FileContentReaderInterface
from app.application.interfaces.report_exporter_interface import ReportExporterInterface

# Servicios de Aplicación
from app.application.services.file_filter_service import FileFilterService
from app.application.services.secret_pattern_detector_service import SecretPatternDetectorService
from app.application.services.entropy_detector_service import EntropyDetectorService
from app.application.services.sensitive_filename_detector_service import SensitiveFilenameDetectorService
from app.application.services.git_history_detector_service import GitHistoryDetectorService
from app.application.services.masking_service import MaskingService
from app.application.services.risk_analyzer_service import RiskAnalyzerService
from app.application.services.score_calculator_service import ScoreCalculatorService
from app.application.services.recommendation_service import RecommendationService


class ScanSensitiveInfoUseCase:
    """
    Caso de uso central (Interactor) del sistema.
    Orquesta el flujo completo de escaneo estático y Git de manera agnóstica a la infraestructura.

    Refactorizado para cumplir con límites estrictos de Complejidad Cognitiva (< 15).
    """

    def __init__(
        self,
        repository_reader: RepositoryReaderInterface,
        file_reader: FileContentReaderInterface,
        excel_exporter: ReportExporterInterface,
        json_exporter: ReportExporterInterface,
        file_filter: FileFilterService,
        pattern_detector: SecretPatternDetectorService,
        entropy_detector: EntropyDetectorService,
        filename_detector: SensitiveFilenameDetectorService,
        git_history_detector: GitHistoryDetectorService,
        masking_service: MaskingService,
        risk_analyzer: RiskAnalyzerService,
        score_calculator: ScoreCalculatorService,
        recommendation_service: RecommendationService
    ):
        self.repository_reader = repository_reader
        self.file_reader = file_reader
        self.excel_exporter = excel_exporter
        self.json_exporter = json_exporter
        self.file_filter = file_filter
        self.pattern_detector = pattern_detector
        self.entropy_detector = entropy_detector
        self.filename_detector = filename_detector
        self.git_history_detector = git_history_detector
        self.masking_service = masking_service
        self.risk_analyzer = risk_analyzer
        self.score_calculator = score_calculator
        self.recommendation_service = recommendation_service

    def execute(
        self,
        entrada_dir: Path,
        salida_dir: Path,
        excluded_dirs: set[str],
        allowed_extensions: set[str],
        max_file_size_bytes: int,
        entropy_threshold: float,
        min_entropy_len: int,
        git_history_enabled: bool,
        excel_report_name: str,
        json_report_name: str,
        logger_callback=None
    ) -> List[ScanReport]:
        """
        Ejecuta el análisis defensivo sobre todas las carpetas dentro de la ruta de entrada.
        """
        def log(msg: str, level: str = "info"):
            if logger_callback:
                logger_callback(msg, level)

        log("Descubriendo repositorios en datos_entrada...", "info")
        targets = self.repository_reader.scan_directories(entrada_dir)

        if not targets:
            log("No se encontraron carpetas o repositorios para analizar en datos_entrada.", "warning")
            return []

        reports: List[ScanReport] = []

        for target in targets:
            report = self._scan_target(
                target=target,
                entrada_dir=entrada_dir,
                salida_dir=salida_dir,
                excluded_dirs=excluded_dirs,
                allowed_extensions=allowed_extensions,
                max_file_size_bytes=max_file_size_bytes,
                entropy_threshold=entropy_threshold,
                min_entropy_len=min_entropy_len,
                git_history_enabled=git_history_enabled,
                excel_report_name=excel_report_name,
                json_report_name=json_report_name,
                log=log
            )
            reports.append(report)

        log("Proceso finalizado", "info")
        return reports

    def _scan_target(
        self,
        target: ScanTarget,
        entrada_dir: Path,
        salida_dir: Path,
        excluded_dirs: set[str],
        allowed_extensions: set[str],
        max_file_size_bytes: int,
        entropy_threshold: float,
        min_entropy_len: int,
        git_history_enabled: bool,
        excel_report_name: str,
        json_report_name: str,
        log
    ) -> ScanReport:
        """Audita recursivamente un único repositorio o proyecto candidato."""
        log(f"Analizando repositorio: {target.name}", "info")

        findings: List[SecretFinding] = []
        errores: List[Dict[str, Any]] = []
        total_analizados = 0
        total_omitidos = 0

        log("Filtrando archivos candidatos...", "info")
        all_files = self.repository_reader.get_candidate_files(
            target, excluded_dirs, allowed_extensions)

        for file_path in all_files:
            analyzed = self._scan_single_file(
                file_path=file_path,
                entrada_dir=entrada_dir,
                excluded_dirs=excluded_dirs,
                allowed_extensions=allowed_extensions,
                max_file_size_bytes=max_file_size_bytes,
                entropy_threshold=entropy_threshold,
                min_entropy_len=min_entropy_len,
                findings=findings,
                errores=errores,
                log=log
            )
            if analyzed:
                total_analizados += 1
            else:
                total_omitidos += 1

        # 2. Analizar Historial de Git Local (opcional)
        self._scan_git_history_if_enabled(
            target, git_history_enabled, findings, errores, log)

        # 3. Consolidar Métricas y Asignar Severidad del Repositorio
        total_findings = len(findings)
        criticos = sum(1 for f in findings if f.severidad ==
                       FindingSeverity.CRITICAL)
        altos = sum(1 for f in findings if f.severidad == FindingSeverity.HIGH)
        medios = sum(1 for f in findings if f.severidad ==
                     FindingSeverity.MEDIUM)
        bajos = sum(1 for f in findings if f.severidad == FindingSeverity.LOW)

        finding_scores = [f.score for f in findings]
        score_general = self.score_calculator.calculate_repository_score(
            finding_scores)
        nivel_riesgo = self._determine_repository_risk(score_general)

        report = ScanReport(
            total_archivos_analizados=total_analizados,
            total_archivos_omitidos=total_omitidos,
            total_hallazgos=total_findings,
            hallazgos_criticos=criticos,
            hallazgos_altos=altos,
            hallazgos_medios=medios,
            hallazgos_bajos=bajos,
            findings=findings,
            errores=errores,
            fecha_analisis=datetime.now(),
            score_general=score_general,
            nivel_riesgo=nivel_riesgo
        )

        # 4. Exportar Reportes Consolidados a Excel y JSON
        log("Generando reporte Excel...", "info")
        excel_path = self.excel_exporter.export(
            report, salida_dir, excel_report_name)
        log("Generando reporte JSON...", "info")
        self.json_exporter.export(report, salida_dir, json_report_name)

        log(
            f"Reporte generado correctamente en datos_salida/ ({excel_path.name})", "info")
        return report

    def _scan_single_file(
        self,
        file_path: Path,
        entrada_dir: Path,
        excluded_dirs: set[str],
        allowed_extensions: set[str],
        max_file_size_bytes: int,
        entropy_threshold: float,
        min_entropy_len: int,
        findings: List[SecretFinding],
        errores: List[Dict[str, Any]],
        log
    ) -> bool:
        """Determina la viabilidad de lectura y audita los contenidos de un archivo estático."""
        if not self.file_filter.should_analyze(file_path, excluded_dirs, allowed_extensions, max_file_size_bytes):
            return False

        relative_file_path = file_path.relative_to(entrada_dir)

        # A. Analizar si el nombre de archivo de por sí es sensible (ej: .env, credentials.json)
        filename_issue = self.filename_detector.detect_sensitive_filename(
            file_path)
        if filename_issue:
            sec_type = filename_issue["tipo_secreto"]
            score = self.score_calculator.calculate_finding_score(
                sec_type, filename_issue["descripcion"])
            severity = self.risk_analyzer.analyze_severity(sec_type, score)
            remedy = self.recommendation_service.generate_recommendation(
                sec_type)

            finding = SecretFinding(
                archivo=str(relative_file_path),
                linea=0,  # 0 indica que aplica a todo el archivo por su nombre
                tipo_secreto=sec_type,
                severidad=severity,
                score=score,
                evidencia_enmascarada="[Exposición de archivo completo por nombre]",
                descripcion=filename_issue["descripcion"],
                recomendacion=remedy,
                origen="archivo",
                fecha_analisis=datetime.now()
            )
            findings.append(finding)

        # B. Escaneo de contenido de línea por línea
        log(f"Analizando archivo: {relative_file_path}", "debug")
        try:
            for line_num, line_content in self.file_reader.read_lines(file_path):
                self._scan_line_content(
                    line_num=line_num,
                    line_content=line_content,
                    relative_file_path=relative_file_path,
                    findings=findings,
                    entropy_threshold=entropy_threshold,
                    min_entropy_len=min_entropy_len,
                    log=log
                )
        except Exception as ex:
            log(
                f"Error al analizar el archivo {relative_file_path}: {str(ex)}", "error")
            errores.append({
                "archivo": str(relative_file_path),
                "tipo_error": type(ex).__name__,
                "mensaje_error": str(ex),
                "fecha_analisis": datetime.now()
            })

        return True

    def _scan_line_content(
        self,
        line_num: int,
        line_content: str,
        relative_file_path: Path,
        findings: List[SecretFinding],
        entropy_threshold: float,
        min_entropy_len: int,
        log
    ) -> None:
        """Aplica heurísticas Regex y de entropía sobre el contenido físico de una línea de texto."""
        # 1. Escaneo por Patrones Regex
        pattern_hits = self.pattern_detector.detect_secrets(line_content)
        for hit in pattern_hits:
            sec_type = hit["tipo_secreto"]
            raw_val = hit["evidencia"]
            masked_val = self.masking_service.mask(raw_val)

            score = self.score_calculator.calculate_finding_score(
                sec_type, hit["descripcion"])
            severity = self.risk_analyzer.analyze_severity(sec_type, score)
            remedy = self.recommendation_service.generate_recommendation(
                sec_type)

            finding = SecretFinding(
                archivo=str(relative_file_path),
                linea=line_num,
                tipo_secreto=sec_type,
                severidad=severity,
                score=score,
                evidencia_enmascarada=masked_val,
                descripcion=hit["descripcion"],
                recomendacion=remedy,
                origen="archivo",
                fecha_analisis=datetime.now()
            )
            findings.append(finding)
            log(
                f"Posible secreto detectado y enmascarado en {relative_file_path}:{line_num}", "warning")

        # 2. Escaneo por Entropía Criptográfica
        entropy_hits = self.entropy_detector.find_high_entropy_strings(
            line_content, threshold=entropy_threshold, min_len=min_entropy_len
        )
        for candidate, entropy_val in entropy_hits:
            # Evitar reportar la misma palabra si ya fue catalogada por patrón regex en esta línea
            is_redundant = any(
                f.linea == line_num and candidate in f.evidencia_enmascarada
                for f in findings if f.archivo == str(relative_file_path)
            )
            if is_redundant:
                continue

            masked_candidate = self.masking_service.mask(candidate)
            sec_type = SecretType.HIGH_ENTROPY_STRING
            score = self.score_calculator.calculate_finding_score(
                sec_type, f"Cadena con alta entropía {entropy_val:.2f}"
            )
            severity = self.risk_analyzer.analyze_severity(sec_type, score)
            remedy = self.recommendation_service.generate_recommendation(
                sec_type)

            finding = SecretFinding(
                archivo=str(relative_file_path),
                linea=line_num,
                tipo_secreto=sec_type,
                severidad=severity,
                score=score,
                evidencia_enmascarada=masked_candidate,
                descripcion=f"Cadena con alta entropía criptográfica detectada ({entropy_val:.2f}).",
                recomendacion=remedy,
                origen="archivo",
                fecha_analisis=datetime.now()
            )
            findings.append(finding)
            log(
                f"Posible secreto por entropía en {relative_file_path}:{line_num}", "warning")

    def _scan_git_history_if_enabled(
        self,
        target: ScanTarget,
        git_history_enabled: bool,
        findings: List[SecretFinding],
        errores: List[Dict[str, Any]],
        log
    ) -> None:
        """Realiza auditoría del historial de commits local de Git si está habilitado."""
        if not git_history_enabled:
            return

        log("Analizando historial Git local...", "info")
        try:
            git_findings = self.git_history_detector.scan_git_history(
                Path(target.path))
            findings.extend(git_findings)
        except Exception as ex:
            log(
                f"No se pudo completar el análisis del historial Git para {target.name}: {str(ex)}", "warning")
            errores.append({
                "archivo": "Historial Git",
                "tipo_error": type(ex).__name__,
                "mensaje_error": f"Falla en lectura de commits: {str(ex)}",
                "fecha_analisis": datetime.now()
            })

    def _determine_repository_risk(self, score_general: float) -> RiskLevel:
        """Determina de forma limpia el nivel de riesgo del repositorio basándose en su score consolidado."""
        if score_general >= 76.0:
            return RiskLevel.CRITICAL
        elif score_general >= 51.0:
            return RiskLevel.HIGH
        elif score_general >= 21.0:
            return RiskLevel.MEDIUM
        return RiskLevel.LOW
