# Análisis de flujo – Playbook de enriquecimiento de autenticación sospechosa

Este documento describe el **flujo lógico de análisis** del playbook ubicado en:

`event_analysis/auth_anomaly_enrichment/`

Se debe leer junto con:

- `threat_model.md`
- `event_schema.md`

---

## 1. Visión general del flujo

**Flujo lógico de alto nivel:**

`Input (eventos de autenticación) → Validación y normalización → Enriquecimiento → Clasificación y etiquetado → Salida estructurada para SOC/SIEM`

---

## 2. Input

### 2.1 Origen de los datos

**Fuentes principales:**

- Logs de autenticación de:
  - IdP (SSO, SAML/OIDC, MFA).
  - Directorio activo / LDAP.
  - VPN / gateways de acceso remoto.
  - Aplicaciones críticas internas.

**Formato esperado:**

- Eventos individuales (por ejemplo, JSON) o registros normalizables a un esquema interno.

### 2.2 Suposiciones sobre input

- Cada evento representa una unidad de autenticación (éxito o fallo).
- Campos mínimos esperados (conceptual):
  - `timestamp`
  - `user` (identificador de cuenta)
  - `src_ip`
  - `auth_result` (`success`/`failure`)
  - `auth_method` (`password`, `MFA`, etc.) cuando esté disponible
- Los eventos pueden ser:
  - Ruidosos (contener campos no relevantes).
  - Parciales (con campos ausentes).

---

## 3. Validación y normalización

### 3.1 Objetivos

Proteger al playbook de:

- Entradas malformadas.
- Eventos sobredimensionados.
- Campos inesperados que puedan romper el flujo.

Y garantizar que la salida se base solo en datos:

- Tipados.
- Con tamaño y formato controlados.

### 3.2 Pasos de validación

#### 3.2.1 Límites de tamaño

- Límite superior de:
  - Tamaño por evento (bytes).
  - Longitud máxima por campo crítico (por ejemplo, `user`, `src_ip`, `client_app`).
- Eventos que excedan los límites:
  - Se marcan como rechazados por tamaño.
  - Se loguean como errores de validación (sin incluir payload completo).

#### 3.2.2 Validación de esquema

- Se aplica un esquema de evento normalizado con:
  - Campos obligatorios mínimos (por ejemplo: `timestamp`, `user`, `auth_result`).
  - Campos opcionales conocidos.
  - Rechazo o marcaje de campos inesperados (deny-by-default).
- Eventos con estructura inválida:
  - Se descartan o se marcan como inválidos, según política.
  - Se registra el error a nivel de metadatos, nunca el contenido completo si es sensible o excesivo.

#### 3.2.3 Normalización

- Unificación de:
  - Formatos de `timestamp`.
  - Códigos de resultado (`SUCCESS`/`FAIL` → `success`/`failure`).
  - Representación de métodos de autenticación.
- Resultado:
  - Objeto interno **“evento de autenticación normalizado”** listo para enriquecimiento.

---

## 4. Enriquecimiento

### 4.1 Objetivos

Añadir contexto útil para el analista sin:

- Exponer más datos de los necesarios.
- Introducir sesgos no controlados.

### 4.2 Tipos de enriquecimiento

**Contexto de identidad**

- Tipo de cuenta:
  - Usuario estándar.
  - Administrador.
  - Cuenta de servicio.
- Grupos / roles de alto nivel (sin exponer listas completas innecesarias).
- Estado de la cuenta:
  - Activa, bloqueada, reciente alta, etc.

**Contexto de red / IP**

- GeoIP aproximado (país / región).
- ASN / ISP.
- Indicador reputacional (por ejemplo, categorías alto nivel: `desconocido`, `bajo_riesgo`, `alto_riesgo`), sin exponer detalles internos de las fuentes de CTI.

**Contexto histórico**

- Patrón temporal del usuario:
  - Horarios habituales de login.
- Orígenes habituales:
  - Rango de IPs o regiones.
  - Dispositivos / hostnames conocidos cuando aplique.

### 4.3 Controles durante el enriquecimiento

- **Minimización de datos**:
  - Solo se enriquece con lo estrictamente necesario para apoyar la decisión humana.
- **Gestión de errores**:
  - Fallos de APIs externas o de consultas internas:
    - No bloquean el procesamiento completo.
    - El evento se marca con un campo de `enriquecimiento parcial` o `error de enriquecimiento`.
- **Límites de frecuencia / tiempo**:
  - Timeouts razonables para evitar DoS por dependencias lentas.
  - Posible caching interno (si se usa) con límites claros.

---

## 5. Clasificación y etiquetado

### 5.1 Objetivo

Proporcionar **señales estructuradas** que ayuden a priorizar, sin dar un veredicto definitivo.

### 5.2 Ejemplos de etiquetas

**Dimensiones principales:**

- `riesgo_origen` (por ejemplo: `habitual`, `nuevo`, `anómalo`).
- `riesgo_cuenta` (por ejemplo: `standard`, `privileged`, `service_account`).
- `coherencia_horaria` (por ejemplo: `habitual`, `fuera_de_rango`).
- `mfa_context` (por ejemplo: `mfa_used`, `mfa_not_used_when_expected`).

**Reglas de clasificación simples (ejemplos conceptuales):**

- Autenticación exitosa de cuenta privilegiada desde ASN no habitual → etiqueta `origen_anómalo_privileged`.
- Múltiples fallos de autenticación desde una misma IP hacia varios usuarios en un intervalo corto → etiqueta `posible_password_spraying`.

### 5.3 Salida intermedia

El evento resultante incluye:

- Evento normalizado.
- Enriquecimientos aplicados.
- Conjunto de etiquetas (`tags`) y/o flags de riesgo.
- Metadatos de calidad:
  - `enrichment_status` (`completo`, `parcial`, `fallido`).
  - `validation_status` (`válido`, `inválido`).

---

## 6. Salida final y consumo por SOC

### 6.1 Formato de salida

- Formato estructurado (por ejemplo, JSON) con:
  - Campos normalizados.
  - Enriquecimiento mínimo necesario.
  - Etiquetas de riesgo y contexto.
- Diseñado para:
  - Integrarse con SIEM (ingesta directa o vía pipeline).
  - Ser consultado desde dashboards internos del SOC.

### 6.2 Logging y trazabilidad

Se registran:

- Eventos aceptados, rechazados y parcialmente procesados.
- Errores de validación/parsing (sin payloads completos ni secretos).
- Fallos de dependencias externas (con información suficiente para depuración, sin exponer secretos ni datos sensibles).

Cada ejecución relevante incluye:

- Timestamps.
- Identificador de fuente.
- `Correlation ID` / `request ID` cuando aplique.

---

## 7. Decisiones que toma el sistema

El playbook **sí** toma las siguientes decisiones automáticas:

- Aceptar, rechazar o marcar eventos en función de:
  - Validación de esquema.
  - Límites de tamaño.
- Aplicar o no enriquecimientos específicos según:
  - Disponibilidad de datos.
  - Resultado de llamadas a dependencias (éxito, timeout, fallo).
- Asignar etiquetas de riesgo (bajo/medio/alto relativo) basadas en:
  - Tipo de cuenta.
  - Origen de red.
  - Historial conocido.
  - Resultado de autenticación.

Estas decisiones impactan en:

- Priorización inicial.
- Visibilidad en SIEM/dashboards.

---

## 8. Decisiones que no toma el sistema

El playbook **no** debe:

- Bloquear cuentas, revocar sesiones ni modificar políticas de autenticación.
- Escalar automáticamente incidentes a categoría crítica sin revisión humana.
- Cerrar tickets ni marcar incidentes como falsos positivos por sí mismo.
- Interpretar la ausencia de etiquetas de riesgo como evidencia de seguridad.

**Responsabilidad humana:**

- Analistas SOC:
  - Interpretan el contexto enriquecido.
  - Deciden si se escala, se descarta o se continúa investigando.
- Líderes de equipo / arquitectos de seguridad:
  - Ajustan los umbrales y reglas con base en:
    - Feedback operativo.
    - Cambios en el entorno de amenazas.

---

## 9. Relación con el threat model

Este flujo:

- Implementa las medidas de mitigación descritas en `threat_model.md`:
  - Validación estricta de entrada.
  - Mínimo privilegio.
  - Logging estructurado.
  - Resiliencia ante errores y DoS lógicos.
- Refuerza las advertencias:
  - El playbook no es una fuente de verdad absoluta.
  - Los resultados sirven como apoyo, no como sustituto del juicio del analista.

---

## 10. Detecciones actuales

- **auth_success_privileged_from_unusual_asn**
  - **Condiciones clave**: autenticación **exitosa** de cuenta marcada como `privileged_user` desde un ASN que no figura en el conjunto histórico/habitual para esa cuenta (o grupo equivalente).
  - **Riesgos de falsos positivos**: usuarios que viajan, uso de una nueva VPN corporativa o cambios recientes de proveedor de conectividad.
  - **Uso previsto**: señal de apoyo a **priorización y triage**. No debe utilizarse para bloquear automáticamente ni como veredicto único sobre compromiso.