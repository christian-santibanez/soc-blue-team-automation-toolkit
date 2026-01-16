"""Módulo de recolección controlada de información pública.
Incluye validación estricta de entradas y controles de red básicos.
"""

from .secure_scraper import SecureScraper
from .input_validation import validate_url
from .network_controls import is_domain_allowed
