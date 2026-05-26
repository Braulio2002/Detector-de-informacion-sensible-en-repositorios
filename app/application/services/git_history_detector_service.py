from datetime import datetime
from pathlib import Path
from typing import List
from app.application.interfaces.git_history_reader_interface import GitHistoryReaderInterface
from app.application.services.secret_pattern_detector_service import SecretPatternDetectorService
from app.application.services.entropy_detector_service import EntropyDetectorService
from app.application.services.masking_service import MaskingService
from app.application.services.score_calculator_service import ScoreCalculatorService
from app.application.services.risk_analyzer_service import RiskAnalyzerService
from app.application.services.recommendation_service import RecommendationService
from app.domain.entities.secret_finding import SecretFinding
from app.domain.value_objects.secret_type import SecretType


class GitHistoryDetectorService:
    """
    Servicio de aplicación para coordinar el escaneo pasivo del historial local de Git.
    Utiliza el puerto GitHistoryReaderInterface y valida secretos en adiciones de commits.
    """

    def __init__(
        self,
        git_reader: GitHistoryReaderInterface,
        pattern_detector: SecretPatternDetectorService,
        entropy_detector: EntropyDetectorService,
        masking_service: MaskingService,
        score_calculator: ScoreCalculatorService,
        risk_analyzer: RiskAnalyzerService,
        recommendation_service: RecommendationService
    ):
        self.git_reader = git_reader
        self.pattern_detector = pattern_detector
        self.entropy_detector = entropy_detector
        self.masking_service = masking_service
        self.score_calculator = score_calculator
        self.risk_analyzer = risk_analyzer
        self.recommendation_service = recommendation_service

    def scan_git_history(self, repo_path: Path) -> List[SecretFinding]:
        """
        Escanea commits locales buscando secretos expuestos históricamente.
        """
        findings: List[SecretFinding] = []

        if not self.git_reader.is_git_repository(repo_path):
            return findings

        # Procesar adiciones en commits de forma secuencial
        for commit_hash, file_name, line_num, line_content in self.git_reader.read_history(repo_path):
            # A. Escaneo por Patrones Regex en commits
            pattern_matches = self.pattern_detector.detect_secrets(
                line_content)
            for match in pattern_matches:
                sec_type = match["tipo_secreto"]
                raw_val = match["evidencia"]
                masked_val = self.masking_service.mask(raw_val)

                score = self.score_calculator.calculate_finding_score(
                    sec_type, match["descripcion"])
                severity = self.risk_analyzer.analyze_severity(sec_type, score)
                remedy = self.recommendation_service.generate_recommendation(
                    sec_type)

                finding = SecretFinding(
                    archivo=f"{file_name} (Commit: {commit_hash[:8]})",
                    linea=line_num,
                    tipo_secreto=sec_type,
                    severidad=severity,
                    score=score,
                    evidencia_enmascarada=masked_val,
                    descripcion=f"{match['descripcion']} (Detectado en historial de commits).",
                    recomendacion=remedy,
                    origen="git_history",
                    fecha_analisis=datetime.now()
                )
                findings.append(finding)

            # B. Escaneo por Entropía Criptográfica en commits
            entropy_matches = self.entropy_detector.find_high_entropy_strings(
                line_content)
            for candidate, entropy_val in entropy_matches:
                # Prevenir duplicidad si un token estructurado ya fue capturado por Regex en la misma línea
                is_redundant = any(
                    f.linea == line_num and candidate in f.evidencia_enmascarada
                    for f in findings if f.archivo.startswith(file_name)
                )
                if is_redundant:
                    continue

                masked_candidate = self.masking_service.mask(candidate)
                sec_type = SecretType.HIGH_ENTROPY_STRING
                score = self.score_calculator.calculate_finding_score(
                    sec_type, f"Cadena aleatoria con entropía {entropy_val:.2f}"
                )
                severity = self.risk_analyzer.analyze_severity(sec_type, score)
                remedy = self.recommendation_service.generate_recommendation(
                    sec_type)

                finding = SecretFinding(
                    archivo=f"{file_name} (Commit: {commit_hash[:8]})",
                    linea=line_num,
                    tipo_secreto=sec_type,
                    severidad=severity,
                    score=score,
                    evidencia_enmascarada=masked_candidate,
                    descripcion=f"Cadena sospechosa de alta entropía ({entropy_val:.2f}) encontrada en commits.",
                    recomendacion=remedy,
                    origen="git_history",
                    fecha_analisis=datetime.now()
                )
                findings.append(finding)

        return findings
