class MaskingService:
    """Servicio encargado de enmascarar valores sensibles para evitar su fuga en reportes o logs."""

    def mask(self, secret: str) -> str:
        """
        Enmascara un secreto de manera que conserve parte de su estructura identificable
        (para que el auditor sepa a qué llave corresponde) pero oculte su valor real.

        Ejemplos:
          - sk_live_XYZ... -> sk_live_XYZ...*******1234
          - 12345 -> ********
        """
        if not secret:
            return ""

        secret = secret.strip()
        length = len(secret)

        # 1. Valores cortos se enmascaran por completo
        if length <= 8:
            return "********"

        # 2. Valores largos (tokens, llaves privadas, strings de conexión, etc.)
        if length > 16:
            # Comprobar prefijos de tecnologías conocidas
            prefixes = ["sk_live_", "sk_test_", "ghp_",
                        "gho_", "ghu_", "ghs_", "ghr_", "xoxb-"]
            for prefix in prefixes:
                if secret.lower().startswith(prefix):
                    prefix_len = len(prefix)
                    # Mostrar el prefijo + 4 caracteres y los últimos 4 caracteres
                    visible_start = prefix_len + 4
                    if visible_start < length - 6:
                        return f"{secret[:visible_start]}***************{secret[-4:]}"

            # Caso general de string largo (ej. AWS key o hashes de conexión)
            first_n = min(12, max(4, length // 4))
            last_n = min(4, max(2, length // 8))
            if first_n + last_n < length:
                return f"{secret[:first_n]}***************{secret[-last_n:]}"

        # 3. Caso intermedio (longitud entre 9 y 16)
        return f"{secret[:2]}*******{secret[-2:]}"
