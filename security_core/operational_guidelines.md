# Guía Operativa para el Uso del Toolkit

Este documento ofrece recomendaciones prácticas para el uso del **SOC Blue Team Automation Toolkit** en un entorno operativo.

## Roles y responsabilidades

- **Analistas SOC:** pueden usar los scripts de `examples/` y los módulos de análisis y limpieza para acelerar investigaciones.
- **Ingenieros de seguridad / automatización:** pueden integrar estos módulos en pipelines internos (por ejemplo, jobs de orquestación, playbooks SOAR).

## Recomendaciones generales

- Usa entornos virtuales dedicados por proyecto o por entorno (desarrollo, pruebas, producción).
- Ejecútalo preferentemente desde estaciones de trabajo seguras o servidores controlados del SOC.
- Mantén separado el entorno de pruebas de datos sintéticos del entorno donde se manejan datos reales.

## Manejo de datos sensibles

- Considera todos los logs y ficheros de evidencia como datos sensibles.
- Aplica las políticas internas de clasificación de información de tu organización.
- Evita copiar datos de producción a entornos personales o sin controles adecuados.

## Logging y auditoría

- Activa logging con `LOG_LEVEL=INFO` o superior en entornos productivos.
- Conserva logs de uso cuando sea necesario para trazabilidad, de acuerdo con la normativa local.
- Evita registrar información excesivamente sensible (por ejemplo, contenido completo de payloads) salvo que sea estrictamente necesario.

## Integración con otras herramientas SOC

- Este toolkit está pensado como complemento de herramientas como SIEM, EDR, sistemas de ticketing o SOAR.
- Puede utilizarse para:
  - Post-procesamiento de exportaciones de logs del SIEM.
  - Limpieza de listas de usuarios o activos para campañas de remediación.
  - Generación de reportes de incidentes a partir de datos consolidados.

## Ciclo de vida y mantenimiento

- Revisa periódicamente las dependencias definidas en `requirements.txt`.
- Prueba los cambios en entorno de laboratorio antes de integrarlos en flujos críticos.
- Documenta las personalizaciones locales para futuras auditorías o traspasos de conocimiento.

