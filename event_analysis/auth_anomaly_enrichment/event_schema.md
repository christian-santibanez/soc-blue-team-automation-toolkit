# Schema conceptual de evento de autenticación normalizado

Este documento define el **schema conceptual** del evento de autenticación normalizado utilizado por el playbook de enriquecimiento en:

[event_analysis/auth_anomaly_enrichment/](cci:9://file:///c:/Users/chris/Desktop/soc-blue-team-automation-toolkit/event_analysis/auth_anomaly_enrichment:0:0-0:0)

Su objetivo es:

- Proveer una estructura **estable y segura por defecto**.
- Servir como contrato para:
  - Parsing y validación de entrada.
  - Enriquecimiento y clasificación.
  - Integración con SIEM / pipelines internos.
- Evitar la inclusión de datos innecesarios, sensibles o peligrosos.

---

## 1. Campos obligatorios

Estos campos deben existir y pasar validación de tipo, formato y longitud.

### 1.1 `event_id`

- Tipo: `string`
- Descripción: identificador único del evento (puede venir del origen o generarse en el pipeline).
- Reglas:
  - Longitud máxima: **64** caracteres.
  - Formato recomendado: UUID o equivalente opaco.

### 1.2 `timestamp`

- Tipo: `string`
- Descripción: momento del evento en UTC.
- Reglas:
  - Formato **ISO 8601** (por ejemplo: `2024-01-01T10:00:10Z`).
  - No se aceptan fechas futuras más allá de un pequeño margen (ej. +5 minutos).

### 1.3 `source_system`

- Tipo: `string`
- Descripción: sistema de origen del evento de autenticación.
- Reglas:
  - Longitud máxima: **32** caracteres.
  - Valores permitidos (lista blanca, ampliable controladamente):
    - `idp`
    - `ad`
    - `vpn_gateway`
    - `app_internal`
    - `other_identity_source`

### 1.4 `user_id`

- Tipo: `string`
- Descripción: identificador de cuenta (no es el nombre completo).
- Reglas:
  - Longitud máxima: **128** caracteres.
  - Conjunto de caracteres permitido (ejemplo recomendado):
    - Letras, dígitos, guiones, guiones bajos, puntos y `@`.
    - Regex orientativa: `^[A-Za-z0-9._@-]+$`

### 1.5 `auth_result`

- Tipo: `string` (enum)
- Descripción: resultado de la autenticación.
- Valores permitidos:
  - `success`
  - `failure`

### 1.6 `src_ip`

- Tipo: `string`
- Descripción: dirección IP de origen.
- Reglas:
  - Debe ser una IPv4 o IPv6 válida.
  - Longitud máxima: **45** caracteres (para IPv6).

---

## 2. Campos opcionales (permitidos con control)

Estos campos son opcionales, pero cuando están presentes deben respetar sus restricciones.

### 2.1 `src_port`

- Tipo: `integer`
- Rango permitido: `1`–`65535`.

### 2.2 `src_hostname`

- Tipo: `string`
- Longitud máxima: **255** caracteres.
- Descripción: hostname conocido del origen (si está disponible y es estable).

### 2.3 `location`

- Tipo: `object`
- Descripción: localización geográfica aproximada.
- Campos:
  - `country_code`:
    - Tipo: `string`
    - Longitud: exactamente 2 caracteres (ISO 3166-1 alpha-2), por ejemplo: `US`, `ES`.
  - `region`:
    - Tipo: `string`
    - Longitud máxima: **64** caracteres.
- Restricción:
  - No se almacenan direcciones físicas completas ni coordenadas precisas.

### 2.4 `auth_method`

- Tipo: `string` (enum)
- Valores permitidos (ejemplo base):
  - `password_only`
  - `password_mfa`
  - `mfa_only`
  - `federated`
  - `other`
- Cualquier valor fuera de la lista debe:
  - Normalizarse a `other`, o
  - Provocar rechazo según política.

### 2.5 `mfa_used`

- Tipo: `boolean`
- Descripción: indica si se utilizó MFA de forma efectiva en la autenticación.

### 2.6 `device_id`

- Tipo: `string`
- Descripción: identificador pseudónimo del dispositivo.
- Reglas:
  - Longitud máxima: **128** caracteres.
  - No debe contener PII directa (por ejemplo, no debe ser un hostname con nombre de persona).

### 2.7 `client_app`

- Tipo: `string`
- Descripción: cliente o aplicación desde la que se realiza la autenticación.
- Reglas:
  - Longitud máxima: **64** caracteres.
  - Idealmente, valores mapeados a una lista interna (por ejemplo: `vpn_client`, `web_portal`, `mobile_app`).

### 2.8 `account_type`

- Tipo: `string` (enum, resultado de enriquecimiento)
- Valores permitidos:
  - `standard_user`
  - `privileged_user`
  - `service_account`
  - `unknown`

### 2.9 `risk_tags`

- Tipo: lista de `string`
- Descripción: etiquetas de riesgo asignadas por el playbook.
- Reglas:
  - Longitud máxima por tag: **64** caracteres.
  - Máximo **10** tags por evento.
  - Tags idealmente de una lista blanca interna (ejemplos):
    - `origen_anomalo`
    - `fuera_de_horario`
    - `asn_no_habitual`
    - `mfa_ausente_esperada`

### 2.10 `enrichment_status`

- Tipo: `string` (enum)
- Valores:
  - `none`
  - `partial`
  - `complete`
  - `error`

### 2.11 `validation_status`

- Tipo: `string` (enum)
- Valores sugeridos:
  - `valid`
  - `invalid_schema`
  - `invalid_size`
  - `invalid_format`
  - `invalid_forbidden_fields` (opcional, para eventos con campos explícitamente prohibidos)

### 2.12 `correlation_id`

- Tipo: `string`
- Descripción: identificador para correlacionar este evento con otros en el pipeline.
- Reglas:
  - Longitud máxima: **64** caracteres.

---

## 3. Límites globales de tamaño

Para mitigar abusos de payload y DoS lógicos:

- **Tamaño máximo del evento normalizado**:
  - Recomendado: **≤ 8 KiB** (bytes) en formato serializado (por ejemplo JSON).
  - Si se excede:
    - Marcar como inválido (`validation_status = invalid_size`) y aplicar política de rechazo o truncado seguro.

- **Límites genéricos para strings**:
  - Identificadores (`user_id`, `device_id`, `client_app`, etc.):
    - Hasta **128–255** caracteres según el campo (ver detalle arriba).
  - Etiquetas (`risk_tags`):
    - Hasta **64** caracteres por tag.

---

## 4. Campos explícitamente prohibidos

Por diseño, este schema **no admite** los siguientes tipos de información, ni siquiera como campos opcionales:

### 4.1 Credenciales y secretos

- Ejemplos de nombres de campo que deben ser rechazados/filtrados:
  - `password`, `pass`, `secret`, `token`, `api_key`, `access_token`, `refresh_token`, `session_id`, `cookie`, etc.
- Contenido:
  - Cualquier valor que represente credenciales, factores de autenticación o secretos operativos.

### 4.2 Contenido de factores de autenticación

- Códigos OTP.
- Respuestas de desafíos MFA.
- Respuestas a preguntas de seguridad.

### 4.3 PII sensible no necesaria para autenticación

- Nombre completo (`full_name`), dirección física, teléfono, documento de identidad, datos financieros, etc.
- Emails personales, salvo que estén estrictamente definidos como parte del identificador de cuenta (y aun así, minimizados).

### 4.4 Payloads crudos y logs sin procesar

- Campos tipo:
  - `raw_event`, `raw_log`, `request_body`, `headers_raw`, etc.
- Particularmente si:
  - Superan límites de tamaño.
  - Contienen información no normalizada y no filtrada.

### 4.5 Detalles internos sensibles

- Rutas de sistema ([C:\...](cci:9://file:///...:0:0-0:0), `/var/...`).
- Stack traces.
- Configuración interna detallada de sistemas de autenticación o infraestructura.

**Política recomendada**:

- Si el evento de origen contiene uno o más de estos campos:
  - Los campos se **descartan** en la fase de parsing.
  - Opcionalmente:
    - Se marca el evento con `validation_status = invalid_forbidden_fields`.
    - Se genera un log de seguridad indicando el hallazgo (sin incluir el contenido sensible).

---

## 5. Relación con otros documentos

- Este schema debe interpretarse junto con:
  - [threat_model.md](cci:7://file:///c:/Users/chris/Desktop/soc-blue-team-automation-toolkit/event_analysis/auth_anomaly_enrichment/threat_model.md:0:0-0:0)
  - [analysis_flow.md](cci:7://file:///c:/Users/chris/Desktop/soc-blue-team-automation-toolkit/event_analysis/auth_anomaly_enrichment/analysis_flow.md:0:0-0:0)
- El flujo de análisis:
  - Usa este schema como **contrato de validación y normalización**.
  - Se apoya en los campos definidos aquí para:
    - Enriquecer eventos.
    - Etiquetar riesgo.
    - Loguear resultados de forma estructurada y segura.

---

## 6. Mantenimiento

Este schema conceptual debe revisarse cuando:

- Se introduzcan nuevas fuentes de autenticación o tipos de evento.
- Cambien los requisitos de logging, cumplimiento o privacidad.
- Se detecten nuevos riesgos asociados a campos o tamaños de payload.

Cualquier cambio debe:

- Mantener compatibilidad hacia atrás cuando sea posible, o
- Documentar claramente las migraciones necesarias en pipelines y reglas de SIEM.