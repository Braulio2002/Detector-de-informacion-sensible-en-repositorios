class DomainException(Exception):
    """Clase base para todas las excepciones del dominio."""
    pass


class InvalidTargetException(DomainException):
    """Se lanza cuando la ruta o repositorio a analizar no es válida o no existe."""
    pass


class ScanException(DomainException):
    """Se lanza cuando ocurre un error crítico durante la ejecución del escaneo."""
    pass


class ReportExportException(DomainException):
    """Se lanza cuando hay fallas críticas al exportar los reportes en formatos físicos."""
    pass
