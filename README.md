# SOC Blue Team Automation Toolkit

Repositorio de utilidades defensivas para equipos Blue Team y SOC, orientado a:

- Recolección controlada de información pública
- Análisis básico de eventos y registros
- Normalización y limpieza de datos para análisis
- Generación de reportes de incidentes y auditoría
- Mejora de la trazabilidad y documentación técnica

Este proyecto está diseñado para analistas SOC (incluyendo perfiles junior) y para entornos donde se requiere **código auditable, trazable y orientado a defensa**, sin capacidades ofensivas.

## Objetivos desde el punto de vista SOC

- **Estandarizar tareas repetitivas** (parsing de logs, limpieza de datos, normalización de campos).
- **Acelerar el análisis inicial** de eventos para que el analista pueda centrarse en la interpretación y toma de decisiones.
- **Mejorar la calidad de la evidencia** usada en investigaciones y reportes de incidentes.
- **Fomentar buenas prácticas de seguridad** en scripts internos del SOC (manejo de secretos, logging, validación de entradas).

## Security by Design

Este proyecto sigue un conjunto de reglas internas de desarrollo seguro,
orientadas a Blue Team / SOC, que priorizan:

- Validación estricta de entradas
- Principio de mínimo privilegio
- Logging estructurado y trazable
- Tests con enfoque en escenarios de abuso

Estas reglas se aplican de forma consistente en todo el repositorio.

## Estructura del repositorio

- `event_analysis/`
  - Parsing básico de logs, normalización y detección de anomalías simples.
- `data_collection/`
  - Recolección controlada de información pública con validación estricta.
- `reporting/`
  - Generación de reportes de incidentes (HTML/PDF) y plantillas.
- `data_cleaning/`
  - Limpieza y sanitización de datos (por ejemplo, Excel) usados como evidencia.
- `security_core/`
  - Configuración de logging, gestión de secretos y guías operativas.
- `examples/`
  - Scripts de ejemplo que representan flujos de trabajo reales de analistas SOC.

## Casos de uso simulados

- **Caso 1: Análisis inicial de logs de firewall**  
  1. Usar `examples/analyze_logs.py` para parsear logs CSV/JSON.  
  2. Normalizar campos con `event_analysis.normalization`.  
  3. Ejecutar detecciones simples de anomalías (p.ej. número inusual de conexiones desde una misma IP).  
  4. Exportar un subconjunto de eventos relevantes para análisis manual.

- **Caso 2: Limpieza de evidencia en Excel para un incidente de phishing**  
  1. Recibir un listado de usuarios afectados en un Excel.  
  2. Cargar y limpiar el archivo con `data_cleaning.excel_cleaner`.  
  3. Validar tipos de datos y eliminar filas corruptas o duplicadas.  
  4. Guardar un archivo limpio para su incorporación en el reporte de incidente.

- **Caso 3: Generación de reporte de incidente en PDF**  
  1. Usar `examples/generate_incident_report.py` para construir un objeto de incidente.  
  2. Completar campos como resumen, evidencia, impacto y recomendaciones.  
  3. Generar un HTML a partir de la plantilla y luego un PDF con `reporting.pdf_generator`.  
  4. Archivar el PDF como parte del expediente del incidente.

- **Caso 4: Recolección controlada de información pública**  
  1. Definir dominios/URLs permitidos en variables de entorno/archivo de configuración.  
  2. Usar `examples.collect_public_data.py` junto con `data_collection.secure_scraper` para obtener metadatos públicos (por ejemplo cabeceras HTTP, banners o información de WHOIS).  
  3. Almacenar los resultados respetando los límites definidos y evitando SSRF.

## Flujo de trabajo típico de un analista

1. **Identificación del evento/alerta:** entrada desde SIEM, EDR, firewall u otra fuente.  
2. **Ingesta y parsing:** utilización de `event_analysis.log_parser` para dar formato estructurado a los logs.  
3. **Normalización y limpieza:** uso de `event_analysis.normalization` y `data_cleaning` para asegurar consistencia.  
4. **Detecciones básicas:** aplicación de reglas de `event_analysis.anomaly_detection` para destacar comportamientos sospechosos.  
5. **Contextualización:** apoyo con `data_collection.secure_scraper` para enriquecer con información pública controlada.  
6. **Documentación:** generación de reportes con `reporting.incident_report` y `reporting.pdf_generator`.  
7. **Archivado y trazabilidad:** uso de logs estructurados y convenciones de nombres para auditar el trabajo.

## Tecnologías utilizadas

- **Python 3.9+**
- Librerías sugeridas:
  - `pandas` para manejo de datos tabulares (logs, Excel, CSV).
  - `openpyxl` para tratamiento de ficheros Excel.
  - `requests` para recolección HTTP controlada.
  - `jinja2` para plantillas HTML de reportes.
  - `reportlab` o `weasyprint` (dependiendo del entorno) para generación de PDF.
  - `python-dotenv` para manejo sencillo de variables de entorno en desarrollo.

Consulta `requirements.txt` para ver la lista actualizada de dependencias.

## Advertencias legales y éticas

- Este proyecto está orientado **exclusivamente** a la **defensa**, análisis de incidentes y mejora de la postura de seguridad en entornos propios o administrados de forma legítima.
- No incluye ni pretende incluir funcionalidades ofensivas o de explotación.
- El uso de las utilidades incluidas debe realizarse:
  - Dentro del marco legal aplicable en tu jurisdicción.
  - Con autorización explícita del propietario de los sistemas analizados.
  - Según las políticas internas de tu organización.
- El autor y los colaboradores **no se hacen responsables** de un uso indebido o ilegal de este código.

Para más detalles, revisa `SECURITY.md`.

## Cómo empezar

1. Crear y activar un entorno virtual de Python.
2. Instalar dependencias:

```bash
pip install -r requirements.txt
```

3. Configurar variables de entorno mínimas en `.env` (basado en `.env.example`).
4. Probar los scripts de `examples/`.

## Instalación como paquete (modo editable)

Si quieres integrar este toolkit en otros proyectos Python o usar imports directos sin modificar `sys.path`, puedes instalarlo en modo editable:

```bash
pip install -e .[dev]
```

Esto instalará el proyecto y las dependencias opcionales de desarrollo (`pytest`).

## Ejecución de tests

La batería de tests usa `pytest` y cubre las áreas principales del toolkit:

- Parsing y normalización de logs (`event_analysis`).
- Limpieza y sanitización de Excel (`data_cleaning`).
- Validación de URLs y allowlists (`data_collection`).
- Modelo de reportes de incidente (`reporting`).

Para ejecutar los tests:

```bash
pytest -v
```

Nota: algunos tests de generación de PDF pueden marcarse como "skipped" si el entorno no tiene todas las dependencias nativas de WeasyPrint. Esto es esperado en ciertos sistemas (por ejemplo, Windows sin librerías gráficas adicionales).

## Integración continua (CI)

El repositorio incluye un workflow de GitHub Actions (`.github/workflows/ci.yml`) que:

- Instala dependencias desde `requirements.txt`.
- Ejecuta `pytest -v` en versiones recientes de Python.

Esto ayuda a garantizar que las contribuciones mantengan la calidad y no rompan funcionalidades existentes.

## Contribuciones

- Mantener el enfoque 100 % defensivo.
- Seguir buenas prácticas de logging y manejo de errores.
- Incluir siempre documentación mínima y ejemplos de uso.

Revisa `security_core/operational_guidelines.md` para recomendaciones adicionales de operación segura en entornos SOC.
