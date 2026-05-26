import sys
from app.presentation.cli import CLI
from app.application.use_cases.scan_sensitive_info_use_case import ScanSensitiveInfoUseCase

# Importar infraestructura
from app.infrastructure.readers.local_repository_reader import LocalRepositoryReader
from app.infrastructure.readers.local_file_content_reader import LocalFileContentReader
from app.infrastructure.readers.git_history_reader import GitHistoryReader
from app.infrastructure.exporters.excel_report_exporter import ExcelReportExporter
from app.infrastructure.exporters.json_report_exporter import JsonReportExporter

# Importar servicios de aplicación
from app.application.services.file_filter_service import FileFilterService
from app.application.services.masking_service import MaskingService
from app.application.services.entropy_detector_service import EntropyDetectorService
from app.application.services.secret_pattern_detector_service import SecretPatternDetectorService
from app.application.services.sensitive_filename_detector_service import SensitiveFilenameDetectorService
from app.application.services.git_history_detector_service import GitHistoryDetectorService
from app.application.services.risk_analyzer_service import RiskAnalyzerService
from app.application.services.score_calculator_service import ScoreCalculatorService
from app.application.services.recommendation_service import RecommendationService


def main() -> None:
    """
    Punto de entrada oficial del Auditor Defensivo.
    Inyecta todas las dependencias requeridas y cede el control a la capa de presentación.
    """
    # 1. Inicializar adaptadores de lectura
    repo_reader = LocalRepositoryReader()
    file_reader = LocalFileContentReader()
    git_reader = GitHistoryReader()

    # 2. Inicializar adaptadores de exportación
    excel_exporter = ExcelReportExporter()
    json_exporter = JsonReportExporter()

    # 3. Inicializar servicios de análisis estático
    file_filter = FileFilterService()
    masking_service = MaskingService()
    entropy_detector = EntropyDetectorService()
    pattern_detector = SecretPatternDetectorService()
    filename_detector = SensitiveFilenameDetectorService()
    risk_analyzer = RiskAnalyzerService()
    score_calculator = ScoreCalculatorService()
    recommendation_service = RecommendationService()

    # 4. Inicializar servicio de historial Git
    git_history_detector = GitHistoryDetectorService(
        git_reader=git_reader,
        pattern_detector=pattern_detector,
        entropy_detector=entropy_detector,
        masking_service=masking_service,
        score_calculator=score_calculator,
        risk_analyzer=risk_analyzer,
        recommendation_service=recommendation_service
    )

    # 5. Resolver caso de uso (Interactor)
    use_case = ScanSensitiveInfoUseCase(
        repository_reader=repo_reader,
        file_reader=file_reader,
        excel_exporter=excel_exporter,
        json_exporter=json_exporter,
        file_filter=file_filter,
        pattern_detector=pattern_detector,
        entropy_detector=entropy_detector,
        filename_detector=filename_detector,
        git_history_detector=git_history_detector,
        masking_service=masking_service,
        risk_analyzer=risk_analyzer,
        score_calculator=score_calculator,
        recommendation_service=recommendation_service
    )

    # 6. Inicializar y lanzar CLI
    cli = CLI(use_case)
    cli.run()


if __name__ == "__main__":
    main()
