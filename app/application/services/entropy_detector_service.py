import math
import re
from collections import Counter
from typing import List, Tuple
from app.config.settings import ENTROPY_THRESHOLD, MIN_ENTROPY_WORD_LEN

# Palabras clave comunes de desarrollo e IDs típicos para evitar falsos positivos
COMMON_DEV_WORDS = {
    "import", "export", "require", "package", "default", "function", "class", "interface",
    "constructor", "extends", "implements", "public", "private", "protected", "static", "final",
    "return", "typeof", "instanceof", "undefined", "boolean", "string", "number", "decimal",
    "datetime", "timestamp", "created_at", "updated_at", "deleted_at", "nullable", "database",
    "username", "password", "hostname", "portname", "category", "description", "recommendation",
    "severity", "findings", "scan_target", "secret_finding", "scan_report", "local_repository",
    "local_file", "git_history", "directory", "manager", "excel_report", "json_report",
    "constant", "encoding", "filename", "utility", "exception", "presentation", "infrastructure",
    "application", "domain", "settings", "config", "constants", "logger", "filter", "pattern",
    "true", "false", "null", "none", "override", "async", "await", "yield", "except", "finally",
    "lambda", "assert", "global", "nonlocal", "del", "pass", "break", "continue", "raise", "with",
    "try", "catch", "throw", "struct", "template", "namespace", "virtual", "inline", "friend",
    "package-lock", "node_modules", "tsconfig", "devDependencies", "dependencies"
}


class EntropyDetectorService:
    """
    Servicio encargado de evaluar la entropía de Shannon de los tokens de código.
    Identifica cadenas con alta aleatoriedad que correspondan con API keys, hashes o contraseñas.
    """

    def calculate_entropy(self, text: str) -> float:
        """
        Calcula la entropía de Shannon clásica de una cadena de caracteres.
        H(X) = -sum(P(x) * log2(P(x)))
        """
        if not text:
            return 0.0

        length = len(text)
        counts = Counter(text)
        entropy = 0.0

        for count in counts.values():
            p = count / length
            entropy -= p * math.log2(p)

        return entropy

    def find_high_entropy_strings(
        self,
        text: str,
        threshold: float = ENTROPY_THRESHOLD,
        min_len: int = MIN_ENTROPY_WORD_LEN
    ) -> List[Tuple[str, float]]:
        """
        Escanear una línea de texto y aislar palabras individuales candidatas, 
        calculando su entropía y filtrando falsos positivos comunes del código fuente.
        """
        high_entropy_candidates: List[Tuple[str, float]] = []

        # Aislar cadenas de caracteres alfanuméricas y símbolos que se usan en llaves/base64
        # Ej: tokens de Azure, hashes bcrypt, etc.
        words = re.findall(
            r"\b[a-zA-Z0-9_.+=/-]{" + str(min_len) + r",128}\b", text)

        for word in set(words):
            # 1. Descartar si el token es puramente numérico (ej: IDs largos de base de datos)
            if word.isdigit():
                continue

            # 2. Descartar si coincide con palabras comunes de la jerga de desarrollo
            word_lower = word.lower()
            if word_lower in COMMON_DEV_WORDS:
                continue

            # 3. Descartar si es un string puramente alfabético de menos de 10 caracteres
            # (ej: nombres de variables largos camelCase como 'shouldAnalyze')
            if len(word) < 10 and word.isalpha():
                continue

            # 4. Calcular entropía real
            entropy = self.calculate_entropy(word)
            if entropy >= threshold:
                # Filtrar secuencias monótonas como 'aaaaaaaaaaaaa' comprobando la diversidad
                # de tipos de caracteres (mayúsculas, minúsculas, dígitos, caracteres especiales)
                has_upper = any(c.isupper() for c in word)
                has_lower = any(c.islower() for c in word)
                has_digit = any(c.isdigit() for c in word)
                has_special = any(c in "_-./+=@" for c in word)

                diversity_score = sum(
                    [has_upper, has_lower, has_digit, has_special])

                # Exigir al menos 2 categorías diferentes de caracteres
                if diversity_score >= 2:
                    high_entropy_candidates.append((word, entropy))

        return high_entropy_candidates
