# Política de Seguridad y Uso Responsable

Este documento define las expectativas de seguridad, el alcance y las buenas prácticas recomendadas para el uso del **SOC Blue Team Automation Toolkit**.

## Alcance del proyecto

- Herramientas de **automatización defensiva** para equipos Blue Team y SOC.
- Enfoque en:
  - Recolección controlada de información pública.
  - Análisis y normalización de eventos y registros.
  - Limpieza y preparación de datos para análisis.
  - Generación de reportes de incidentes y auditoría.
- No incluye capacidades ofensivas ni de explotación.

## Principios de uso responsable

- **Legalidad:** usa este toolkit solo donde tengas **autorización explícita** y en cumplimiento de las leyes aplicables.
- **Propiedad de los datos:** trata todos los datos analizados como información sensible. Aplica controles de acceso, cifrado y retención acorde a las políticas de tu organización.
- **Mínimo privilegio:** ejecuta las herramientas con los mínimos privilegios necesarios para la tarea.
- **Trazabilidad:** habilita y conserva logs de uso cuando el contexto lo requiera (por ejemplo, en entornos regulados).

## Buenas prácticas operativas

- Mantén el código y las dependencias **actualizados** (aplica parches de seguridad cuando se publiquen).
- Revisa y valida cualquier cambio antes de introducirlo en flujos de producción.
- Evita incluir credenciales, tokens o secretos en:
  - Código fuente.
  - Repositorios de control de versiones.
  - Ejemplos públicos.
- Usa mecanismos seguros para gestionar secretos, como se describe en `security_core/secrets_management.py`.

## Recolección de información

Las utilidades de `data_collection` están orientadas a la recolección **limitada y controlada** de información pública.

- Configura **listas de permitidos (allowlists)** de dominios/hosts.
- Implementa límites de tiempo y de número de peticiones.
- No utilices estas herramientas para:
  - Evasión de controles de seguridad.
  - Ataques de fuerza bruta o enumeración agresiva.
  - Actividades que violen términos de servicio.

## Seguridad de los datos analizados

- Trata todos los conjuntos de datos como potencialmente sensibles.
- Aplica:
  - Cifrado en reposo y en tránsito cuando sea necesario.
  - Control de acceso basado en roles (RBAC) en las plataformas donde se ejecuten las herramientas.
  - Políticas de retención y borrado seguro adecuadas.

## Gestión de vulnerabilidades

Si identificas una vulnerabilidad de seguridad en este proyecto:

1. No la explotes de forma maliciosa.
2. Documenta de forma responsable el hallazgo.
3. Informa mediante los canales de contacto del mantenedor (por ejemplo, issues privados o correo designado si se publica).

## Limitaciones

- Este toolkit **no sustituye** un programa de seguridad completo ni las herramientas corporativas de SIEM, EDR, etc.
- Las detecciones implementadas son **básicas** y deben complementarse con análisis humano experto y otras fuentes de inteligencia.

## Referencias internas

- `security_core/logging_config.py`: configuración de logging estructurado.
- `security_core/secrets_management.py`: utilidades de manejo seguro de secretos.
- `security_core/operational_guidelines.md`: recomendaciones adicionales de operación segura.
