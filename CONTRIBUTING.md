# Guía de Contribución

Gracias por tu interés en contribuir al **SOC Blue Team Automation Toolkit**. Este proyecto está orientado a automatización defensiva y apoyo a operaciones SOC.

## Principios clave

- **Enfoque 100 % defensivo**: no se aceptan contribuciones con capacidades ofensivas o de explotación.
- **Código auditable**: claridad, simplicidad y trazabilidad por encima de hacks rápidos.
- **Seguridad primero**: manejo cuidadoso de datos sensibles, secretos y errores.

## Requisitos previos

- Python 3.9 o superior.
- Entorno virtual para aislar dependencias.
- `pytest` para ejecutar la batería de tests.

## Flujo de trabajo recomendado

1. Haz un fork del repositorio y clona tu fork.
2. Crea una rama de trabajo descriptiva, por ejemplo:
   - `feature/add-firewall-normalization`
   - `fix/excel-cleaner-validation`
3. Crea un entorno virtual e instala dependencias:

   ```bash
   python -m venv venv
   source venv/bin/activate  # o venv\Scripts\activate en Windows
   pip install -r requirements.txt
   ```

4. Ejecuta los tests antes de subir cambios:

   ```bash
   pytest -v
   ```

5. Asegúrate de que los cambios cumplen con:
   - Estilo de código consistente (PEP8 básico).
   - Logging estructurado usando `security_core.configure_logging` cuando proceda.
   - Manejo de errores sin exponer datos sensibles.

6. Abre un Pull Request describiendo:
   - Contexto del problema o necesidad.
   - Cambios realizados.
   - Impacto en flujos existentes.

## Áreas típicas de contribución

- Nuevos parsers o normalizaciones en `event_analysis` para fuentes de logs concretas.
- Reglas adicionales de validación en `data_cleaning`.
- Nuevas plantillas o tipos de reporte en `reporting/templates`.
- Mejora de controles en `data_collection` (por ejemplo, nuevas políticas de allowlist).
- Ejemplos de uso más avanzados en `examples/`.

## Seguridad y manejo de secretos

- Nunca incluyas credenciales, tokens ni secretos en el código o ejemplos.
- Usa variables de entorno y el helper `security_core.get_secret` para acceder a secretos.
- Si detectas una vulnerabilidad, sigue las pautas de `SECURITY.md`.

## Tests

- Toda funcionalidad nueva debería ir acompañada de tests en `tests/`.
- Si introduces nueva lógica compleja, añade casos que cubran:
  - Camino feliz.
  - Entradas inválidas.
  - Comportamientos límite (edge cases).

Gracias por ayudar a mantener este toolkit útil y profesional para la comunidad Blue Team.
