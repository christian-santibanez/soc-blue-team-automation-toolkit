import re

# Excel Injection: fórmulas peligrosas suelen comenzar por =, +, -, @
DANGEROUS_PREFIX = re.compile(r"^[=+\-@]")


def sanitize_text_cell(value: str) -> str:
    """Mitiga riesgos básicos de Excel Injection en campos de texto.

    - Si el contenido empieza por un prefijo típico de fórmula, antepone un apóstrofo.
    - Deja el resto del texto intacto.
    """
    if value is None:
        return ""
    value_str = str(value)
    if DANGEROUS_PREFIX.match(value_str):
        return "'" + value_str
    return value_str
