import logging
from typing import Optional, List

from pydantic import BaseModel, Field, IPvAnyAddress, constr, validator


logger = logging.getLogger(__name__)


class AuthEventLocation(BaseModel):
    """Localización geográfica aproximada.

    Deliberadamente limitada para evitar exposición innecesaria de datos
    sensibles (no se incluyen direcciones físicas ni coordenadas precisas).
    """

    country_code: Optional[constr(min_length=2, max_length=2)] = Field(
        default=None,
        description="Código de país ISO 3166-1 alpha-2 (por ejemplo, ES, US).",
    )
    region: Optional[constr(max_length=64)] = Field(
        default=None,
        description="Región o área aproximada (máx. 64 caracteres).",
    )


class AuthEventNormalized(BaseModel):
    """Evento de autenticación normalizado según event_schema.md.

    Este modelo aplica:
    - Tipado estricto de campos críticos.
    - Límites de longitud razonables.
    - Validaciones ligeras de formato.
    """

    event_id: constr(max_length=64)
    timestamp: constr(strip_whitespace=True)  # ISO 8601 validado aguas arriba
    source_system: constr(max_length=32)
    user_id: constr(max_length=128, regex=r"^[A-Za-z0-9._@-]+$")
    auth_result: constr(strip_whitespace=True)
    src_ip: IPvAnyAddress

    # Opcionales controlados
    src_port: Optional[int] = None
    src_hostname: Optional[constr(max_length=255)] = None
    location: Optional[AuthEventLocation] = None
    auth_method: Optional[constr(strip_whitespace=True, max_length=32)] = None
    mfa_used: Optional[bool] = None
    device_id: Optional[constr(max_length=128)] = None
    client_app: Optional[constr(max_length=64)] = None
    account_type: Optional[constr(strip_whitespace=True, max_length=32)] = None
    risk_tags: Optional[List[constr(max_length=64)]] = None
    enrichment_status: Optional[constr(strip_whitespace=True, max_length=32)] = None
    validation_status: Optional[constr(strip_whitespace=True, max_length=32)] = None
    correlation_id: Optional[constr(max_length=64)] = None
    # Campo de contexto enriquecido: ASN actual asociado a src_ip.
    # Es opcional y se rellena en una etapa de enriquecimiento previa.
    current_asn: Optional[constr(strip_whitespace=True, max_length=32)] = None

    @validator("auth_result")
    def validate_auth_result(cls, v: str) -> str:
        allowed = {"success", "failure"}
        if v not in allowed:
            raise ValueError("auth_result must be 'success' or 'failure'")
        return v

    @validator("src_port")
    def validate_src_port(cls, v: Optional[int]) -> Optional[int]:
        if v is None:
            return None
        if not (1 <= v <= 65535):
            raise ValueError("src_port must be between 1 and 65535")
        return v

    @validator("risk_tags")
    def validate_risk_tags(cls, v: Optional[List[str]]) -> Optional[List[str]]:
        if v is None:
            return None
        # Límite defensivo de número de etiquetas
        if len(v) > 10:
            raise ValueError("risk_tags must contain at most 10 items")
        return v

    class Config:
        extra = "forbid"  # deny-by-default: no se permiten campos inesperados
