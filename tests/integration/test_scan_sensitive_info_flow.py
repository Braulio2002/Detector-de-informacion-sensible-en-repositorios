import json
import pandas as pd
from pathlib import Path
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

# Parámetros compartidos
from app.shared.constants import EXCLUDED_DIRS, ALLOWED_EXTENSIONS
from app.domain.value_objects.risk_level import RiskLevel

def test_e2e_scanning_integration_flow(tmp_path):
    """
    Simula un flujo de escaneo de extremo a extremo (E2E) con un repositorio de prueba ficticio.
    Comprueba el enmascaramiento total en disco y la exportación multiformato.
    """
    # 1. Crear directorios aislados de prueba
    entrada_dir = tmp_path / "datos_entrada"
    salida_dir = tmp_path / "datos_salida"
    entrada_dir.mkdir()
    salida_dir.mkdir()

    # Carpeta del proyecto mock
    project_dir = entrada_dir / "backend_auth_server"
    project_dir.mkdir()

    # 2. Plantar semillas de vulnerabilidades (secretos simulados)
    # A. Archivo .env expuesto
    env_file = project_dir / ".env"
    env_file.write_text("DB_PASSWORD=myRealPasswordSecret123\nJWT_SECRET=superSecretKeyHere")

    # B. Archivo .py con Stripe Live Key
    py_file = project_dir / "config.py"
    py_file.write_text('STRIPE_KEY = "' + 'sk_live_' + '51NxExampleSecretValueABC123456"\n')

    # C. Certificado / Llave PEM expuesta
    pem_file = project_dir / "private_key.pem"
    pem_file.write_text("-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----\n")

    # D. Archivo en node_modules que debe omitirse
    ignored_file = project_dir / "node_modules" / "express" / "index.js"
    ignored_file.parent.mkdir(parents=True, exist_ok=True)
    ignored_file.write_text('password = "should_not_detect_in_node_modules"')

    # 3. Instanciar y Cablear todas las dependencias
    repo_reader = LocalRepositoryReader()
    file_reader = LocalFileContentReader()
    git_reader = GitHistoryReader()
    
    excel_exporter = ExcelReportExporter()
    json_exporter = JsonReportExporter()

    file_filter = FileFilterService()
    masking_service = MaskingService()
    entropy_detector = EntropyDetectorService()
    pattern_detector = SecretPatternDetectorService()
    filename_detector = SensitiveFilenameDetectorService()
    risk_analyzer = RiskAnalyzerService()
    score_calculator = ScoreCalculatorService()
    recommendation_service = RecommendationService()

    git_history_detector = GitHistoryDetectorService(
        git_reader=git_reader,
        pattern_detector=pattern_detector,
        entropy_detector=entropy_detector,
        masking_service=masking_service,
        score_calculator=score_calculator,
        risk_analyzer=risk_analyzer,
        recommendation_service=recommendation_service
    )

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

    # 4. Lanzar Auditoría
    reports = use_case.execute(
        entrada_dir=entrada_dir,
        salida_dir=salida_dir,
        excluded_dirs=EXCLUDED_DIRS,
        allowed_extensions=ALLOWED_EXTENSIONS,
        max_file_size_bytes=5 * 1024 * 1024,
        entropy_threshold=4.3,
        min_entropy_len=6,
        git_history_enabled=False,  # Apagado para este test a fin de evitar inicializar repo .git local
        excel_report_name="sensitive_info_report.xlsx",
        json_report_name="sensitive_info_report.json"
    )

    # 5. Comprobaciones de Integridad y Métricas
    assert len(reports) == 1
    report = reports[0]

    # Validar archivos analizados y excluidos
    assert report.total_archivos_analizados == 3  # .env, config.py, private_key.pem
    assert report.total_archivos_omitidos == 0     # omitido en descubrimiento de archivos candidatos

    # Validar nivel de riesgo máximo
    assert report.nivel_riesgo == RiskLevel.CRITICAL
    assert report.score_general == 100.0  # PEM llave privada tiene score 100

    # Validar hallazgos en la lista
    assert len(report.findings) >= 3

    # Validar que los secretos reales NUNCA estén en la estructura de hallazgos en memoria
    for f in report.findings:
        assert ("sk_live_" + "51NxExampleSecretValueABC123456") not in f.evidencia_enmascarada
        assert "myRealPasswordSecret123" not in f.evidencia_enmascarada
        assert "superSecretKeyHere" not in f.evidencia_enmascarada

    # 6. Comprobaciones de Archivos de Salida en Disco
    excel_report_path = salida_dir / "sensitive_info_report.xlsx"
    json_report_path = salida_dir / "sensitive_info_report.json"

    assert excel_report_path.exists()
    assert json_report_path.exists()

    # Validar que el reporte JSON sea cargable y seguro
    with open(json_report_path, "r", encoding="utf-8") as jf:
        json_content = json.load(jf)
        assert json_content["total_hallazgos"] == len(report.findings)
        assert json_content["nivel_riesgo"] == "Crítico"

    # Validar que el archivo JSON crudo en disco no filtre secretos reales
    json_raw_data = json_report_path.read_text(encoding="utf-8")
    assert ("sk_live_" + "51NxExampleSecretValueABC123456") not in json_raw_data
    assert "myRealPasswordSecret123" not in json_raw_data

    # Validar Excel con Pandas cargando sus hojas
    excel_sheets = pd.read_excel(excel_report_path, sheet_name=None)
    assert "Resumen" in excel_sheets
    assert "Hallazgos" in excel_sheets
    assert "Archivos Sensibles" in excel_sheets
    assert "Recomendaciones" in excel_sheets
    assert "Errores" in excel_sheets

    # Validar pestaña resumen
    df_resumen = excel_sheets["Resumen"]
    assert df_resumen.iloc[0]["score_general"] == 100.0
    assert df_resumen.iloc[0]["total_archivos_analizados"] == 3
