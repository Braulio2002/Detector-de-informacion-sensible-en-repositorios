import sys
from pathlib import Path
from app.application.use_cases.scan_sensitive_info_use_case import ScanSensitiveInfoUseCase
from app.config import settings
from app.shared.logger import setup_logger
from app.shared.constants import EXCLUDED_DIRS, ALLOWED_EXTENSIONS
from app.domain.value_objects.risk_level import RiskLevel

# Códigos de control ANSI para consola enriquecida
RESET = "\033[0m"
BOLD = "\033[1m"
RED = "\033[31m"
GREEN = "\033[32m"
YELLOW = "\033[33m"
CYAN = "\033[36m"
WHITE = "\033[37m"


class CLI:
    """
    Capa de presentación de la aplicación.
    Orquesta la salida en consola y formatea de forma premium el resumen de riesgos.
    """

    def __init__(self, use_case: ScanSensitiveInfoUseCase):
        self.use_case = use_case
        self.logger = setup_logger()

    def print_banner(self) -> None:
        """Muestra un encabezado premium y estilizado en consola."""
        print(f"{BOLD}{CYAN}" + "=" * 75)
        print("          D E T E C T O R   D E   S E C R E T O S   E N   R E P O S")
        print("                 - Herramienta de Auditoría Defensiva -")
        print("=" * 75 + f"{RESET}")
        print(f" [*] Directorio Entrada : {settings.DATOS_ENTRADA_DIR}")
        print(f" [*] Directorio Salida  : {settings.DATOS_SALIDA_DIR}")
        print(
            f" [*] Análisis Git       : {'HABILITADO' if settings.GIT_HISTORY_ENABLED else 'DESHABILITADO'}")
        print(f" [*] Umbral de Entropía : {settings.ENTROPY_THRESHOLD}")
        print(
            f" [*] Límite de Archivo  : {settings.MAX_FILE_SIZE_BYTES / (1024 * 1024):.1f} Megabytes")
        print(f"{BOLD}{CYAN}" + "=" * 75 + f"{RESET}")

    def run(self) -> None:
        """
        Ejecuta el flujo de presentación.
        Invoca la lógica de negocio y resume el reporte final.
        """
        self.print_banner()

        # Loggers específicos según el nivel de severidad recibido
        def use_case_logger(message: str, level: str = "info"):
            if level == "info":
                self.logger.info(message)
            elif level == "warning":
                self.logger.warning(
                    f"{YELLOW}[!] Secreto Detectado: {message}{RESET}")
            elif level == "error":
                self.logger.error(
                    f"{RED}[❌] Error en Archivo: {message}{RESET}")
            elif level == "debug":
                # Silenciar debug en producción para no saturar consola
                pass

        # Ejecución del Interactor
        try:
            reports = self.use_case.execute(
                entrada_dir=settings.DATOS_ENTRADA_DIR,
                salida_dir=settings.DATOS_SALIDA_DIR,
                excluded_dirs=EXCLUDED_DIRS,
                allowed_extensions=ALLOWED_EXTENSIONS,
                max_file_size_bytes=settings.MAX_FILE_SIZE_BYTES,
                entropy_threshold=settings.ENTROPY_THRESHOLD,
                min_entropy_len=settings.MIN_ENTROPY_WORD_LEN,
                git_history_enabled=settings.GIT_HISTORY_ENABLED,
                excel_report_name=settings.REPORT_EXCEL_BASE_NAME,
                json_report_name=settings.REPORT_JSON_BASE_NAME,
                logger_callback=use_case_logger
            )

            if not reports:
                print(
                    f"\n{BOLD}{YELLOW}[!] No se encontraron repositorios o carpetas para analizar en {settings.DATOS_ENTRADA_DIR}{RESET}")
                print(
                    "    Por favor, coloque sus proyectos bajo la ruta especificada e intente de nuevo.\n")
                return

            # Imprimir resumen de la auditoría en formato premium
            print("\n" + f"{BOLD}{CYAN}" + "=" * 75)
            print(
                "                 R E S U M E N   D E   R I E S G O S   ( D E V S E C O P S )")
            print("=" * 75 + f"{RESET}")

            for report in reports:
                # Estilo dinámico según nivel de riesgo
                if report.nivel_riesgo == RiskLevel.CRITICAL:
                    risk_str = f"{RED}{BOLD}CRÍTICO (Acción Inmediata){RESET}"
                elif report.nivel_riesgo == RiskLevel.HIGH:
                    risk_str = f"{RED}ALTO{RESET}"
                elif report.nivel_riesgo == RiskLevel.MEDIUM:
                    risk_str = f"{YELLOW}MEDIO{RESET}"
                else:
                    risk_str = f"{GREEN}BAJO (Seguro){RESET}"

                print(f"\n {BOLD}📋 Reporte consolidado:{RESET}")
                print(
                    f"  • Total Archivos Analizados : {report.total_archivos_analizados}")
                print(
                    f"  • Total Archivos Omitidos   : {report.total_archivos_omitidos}")
                print(
                    f"  • Total Hallazgos Críticos  : {RED}{report.hallazgos_criticos}{RESET}")
                print(
                    f"  • Total Hallazgos Altos     : {RED}{report.hallazgos_altos}{RESET}")
                print(
                    f"  • Total Hallazgos Medios    : {YELLOW}{report.hallazgos_medios}{RESET}")
                print(
                    f"  • Total Hallazgos Bajos     : {GREEN}{report.hallazgos_bajos}{RESET}")
                print(
                    f"  • Score de Riesgo del Repo  : {BOLD}{report.score_general}/100{RESET}")
                print(f"  • Nivel de Riesgo Evaluado  : {risk_str}")

                if report.errores:
                    print(
                        f"  • Errores Operacionales     : {RED}{len(report.errores)}{RESET} (Detallados en pestaña de reporte)")

            print("\n" + f"{BOLD}{CYAN}" + "=" * 75)
            print(f" {GREEN}[✓] AUDITORÍA COMPLETADA CON ÉXITO{RESET}")
            print(
                f"     Reportes guardados de forma segura en: {settings.DATOS_SALIDA_DIR}")
            print(f"{BOLD}{CYAN}" + "=" * 75 + f"{RESET}\n")

        except Exception as e:
            self.logger.critical(
                f"Falla global crítica no controlada en la capa de presentación: {str(e)}", exc_info=True)
            sys.exit(1)
