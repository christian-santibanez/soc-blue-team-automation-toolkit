# Threat Model – Playbook de Enriquecimiento de Eventos de Autenticación Sospechosa

Ubicación prevista: `event_analysis/auth_anomaly_enrichment/`  
Contexto: Playbook para **apoyar al analista SOC** en el triage y enriquecimiento de eventos de autenticación anómalos.  
**No ejecuta respuesta automática** (no bloquea ni altera sistemas por sí mismo).

---

## 1. Objetivo, alcance y activos protegidos

- **Objetivo principal**  
  Proveer a analistas SOC de un flujo automatizado para:
  - Enriquecer eventos de autenticación sospechosa con contexto adicional.
  - Estandarizar la información para facilitar triage, priorización y escalado.
  - Reducir el tiempo de análisis sin comprometer la seguridad ni generar acciones destructivas.

- **Fuera de alcance**
  - No realiza acciones de respuesta activa (bloqueo de cuentas, cambios de políticas, revocación de sesiones).
  - No sustituye SIEM, EDR ni herramientas corporativas de IAM.

### 1.1 Activos críticos protegidos

- **Cuentas privilegiadas**
  - Administradores.
  - Cuentas de servicio.
  - Cuentas con acceso a sistemas críticos o datos sensibles.

- **Sistemas de autenticación**
  - IdP (SSO, SAML/OIDC, MFA).
  - Directorio activo / LDAP.
  - VPN y otros gateways de acceso remoto.
  - Mecanismos de autenticación de aplicaciones críticas internas.

- **Visibilidad y continuidad del SOC**
  - Integridad del pipeline de:
    - Ingesta de eventos.
    - Análisis y enriquecimiento.
    - Entrega de resultados para triage.
  - Disponibilidad del propio playbook como componente de observabilidad defensiva.

---

## 2. Técnicas MITRE ATT&CK relevantes

El playbook se centra en **detección y análisis** de patrones asociados a:

- **Credential Access (T1110 – Brute Force / Password Spraying)**
  - Múltiples intentos de autenticación fallidos.
  - Variación de usuarios/contraseñas desde la misma IP u origen.

- **Initial Access (T1078 – Valid Accounts / abuso de credenciales válidas)**  
  - Autenticación exitosa desde ubicaciones, dispositivos o patrones de uso inusuales.

- **Defense Evasion (T1078.004 – Cloud Accounts / otros dominios de IAM)**  
  - Uso de cuentas con permisos elevados desde contextos no habituales.

- **Lateral Movement (T1021 – Remote Services)**  
  - Secuencia de autenticaciones a múltiples servicios desde el mismo origen.

- **Persistence (T1136 – Account Creation / uso anómalo de cuentas de servicio)**  
  - Eventos de autenticación de cuentas nuevas o de servicio en horarios o entornos no esperados.

- **Adversary-in-the-Middle (T1557 – MITM) – Contexto indirecto**
  - Cambios bruscos en patrones de origen/red/ASN que, combinados con otros indicadores, podrían sugerir robo de sesión o manipulación en tránsito.

---

## 3. Suposiciones y limitaciones

### 3.1 Suposiciones

- La **infraestructura de autenticación** ya existe y es responsable de:
  - Autenticación, autorización y gestión de sesiones.
  - Emisión y validación de tokens (si aplica).

- El playbook:
  - Recibe **eventos ya generados** por sistemas de autenticación (AD, IdP, VPN, aplicaciones, etc.).
  - No modifica directamente políticas de seguridad ni configuraciones de IAM.

- El entorno donde se ejecuta el playbook:
  - Usa **mínimo privilegio** para leer solo las fuentes de datos necesarias.
  - Cuenta con **logging estructurado** habilitado y encaminado a SIEM/SOC.
  - Está protegido mediante controles de acceso y autenticación adecuados.

### 3.2 Limitaciones

- **Calidad de datos**  
  - Logs incompletos, inconsistentes o con campos ausentes degradan la capacidad de enriquecer y detectar anomalías.

- **No es un motor de correlación completo**  
  - Es un componente de **enriquecimiento y apoyo al análisis**, no un sustituto de reglas complejas de SIEM.

- **Contexto externo limitado**
  - El enriquecimiento con CTI o fuentes externas está sujeto a:
    - Límites de uso.
    - Políticas internas (allowlists, restricciones legales).
    - Latencia y disponibilidad de terceros.

---

## 4. Fuentes de datos esperadas

- **Eventos de autenticación** (entrada primaria):
  - Logs de:
    - Directorio activo / LDAP.
    - IdP (SSO, SAML/OIDC, MFA).
    - VPN y gateways de acceso remoto.
    - Aplicaciones críticas (paneles internos, portales de administración).
  - Campos típicos:
    - `timestamp`, `user`, `src_ip`, `src_host`, `location`,
      `auth_result`, `auth_method`, `device_id`, `client_app`, `mfa_used`.

- **Metadatos de usuario y activos**:
  - Información de cuentas:
    - Tipo de cuenta (usuario, admin, servicio).
    - Unidades organizativas / grupos / roles.
    - Estado (activa, bloqueada, alta reciente).
  - Información de activos:
    - Etiquetas de criticidad.
    - Ubicación (on-prem, cloud, región).
    - Rol del sistema (servidor de BD, aplicación interna, etc.).

- **Contexto de red e IP**:
  - GeoIP (país, región aproximada).
  - ASN / ISP.
  - Reputación de IP (según políticas internas y límites de uso).

- **Histórico de comportamiento**:
  - Horarios habituales de inicio de sesión.
  - Rangos de IP/regiones habituales para un usuario o grupo.
  - Dispositivos/hostnames conocidos.

---

## 5. Superficies de ataque, límites de confianza y STRIDE

### 5.1 Superficies de ataque

- **Entrada de datos desde sistemas de autenticación**:
  - Riesgos:
    - Logs malformados o excesivamente grandes (**resource exhaustion**, log flooding).
    - Campos manipulados que intenten:
      - Romper el parser.
      - Inyectar valores que afecten reportes u otros sistemas consumidores.

- **Integraciones externas de enriquecimiento (CTI, GeoIP, APIs internas/terceros)**:
  - Dependencia de servicios externos/intermedios.
  - Riesgos:
    - Datos falsos o manipulados que alteren la evaluación de riesgo.
    - Indisponibilidad que degrade el flujo de análisis.
    - Exposición de datos sensibles si no se controla estrictamente qué se envía.

- **Canales de salida (logs, reportes, tickets, dashboards)**:
  - Riesgos:
    - Divulgación accidental de información sensible (PII, identificadores internos, detalles de infraestructura).
    - Riesgos de inyección (por ejemplo, XSS en dashboards) si no se escapan adecuadamente los datos.

### 5.2 Límites de confianza

- **Zona de confianza primaria**
  - El playbook se considera parte de la **infraestructura defensiva interna** del SOC.
  - Requiere:
    - Controles de acceso adecuados al entorno de ejecución.
    - Logging de uso y cambios de configuración.

- **Entradas no totalmente confiables**
  - Todos los logs/eventos se tratan como **datos potencialmente manipulables**, incluso si provienen de sistemas internos.
  - Se aplican:
    - Validación de esquema.
    - Límites de tamaño y número de eventos.
    - Marcado especial de eventos anómalos a nivel de formato.

- **Servicios externos o dependencias de terceros**
  - Se consideran **zonas de baja confianza**.
  - Se aplican:
    - Minimización de datos enviados.
    - Timeouts, reintentos limitados y manejo robusto de errores.
    - Filtros estrictos sobre qué campos se exponen.

### 5.3 Vista STRIDE resumida

Aplicando STRIDE al playbook y su contexto:

- **Spoofing**
  - Uso de IPs/proxies/VPNs para simular orígenes legítimos en eventos de autenticación.
  - Riesgo: el enriquecimiento podría clasificar como “habitual” algo que no lo es si no se verifica contexto adicional.

- **Tampering**
  - Manipulación de campos en logs (por ejemplo, `user`, `src_ip`, `client_app`) en puntos intermedios del pipeline.
  - Riesgo: decisiones erróneas de priorización o pérdida de capacidad de detección.

- **Repudiation**
  - Falta de trazabilidad si el logging del propio playbook o del pipeline es deficiente o permite modificaciones.
  - Riesgo: dificultad para demostrar quién hizo qué, cuándo y sobre qué datos.

- **Information Disclosure**
  - Exceso de datos en el enriquecimiento (por ejemplo, PII o detalles internos innecesarios en tickets/reportes).
  - Riesgo: aumento de superficie de exposición en caso de brecha o acceso no autorizado a herramientas de reporte.

- **Denial of Service**
  - Flooding de eventos malformados o sobredimensionados que saturen el playbook o recursos asociados.
  - Riesgo: pérdida temporal de capacidad de análisis y visibilidad durante un incidente.

- **Elevation of Privilege**
  - Permisos excesivos del playbook sobre sistemas de autenticación, directorios de identidad o bases de datos sensibles.
  - Riesgo: un compromiso del entorno del playbook puede escalar a control de identidad o de sistemas críticos.

---

## 6. Riesgos de una automatización mal diseñada

Si este playbook se implementa sin controles adecuados, se introducen riesgos significativos:

- **Falsos negativos críticos**
  - Filtros demasiado agresivos o umbrales mal elegidos pueden ocultar:
    - Ataques de fuerza bruta de baja frecuencia.
    - Actividad de cuentas privilegiadas desde orígenes inusuales.
  - Consecuencia:
    - Compromisos no detectados o detectados demasiado tarde.

- **Falsos positivos masivos**
  - Reglas mal calibradas pueden inundar al SOC de alertas enriquecidas sin valor.
  - Consecuencia:
    - Fatiga de alertas.
    - Riesgo de que analistas ignoren eventos verdaderamente críticos.

- **Sesgos indebidos en la toma de decisiones**
  - Si el analista confía ciegamente en el scoring o categorización generada:
    - Podría descartar manualmente eventos peligrosos con etiqueta de “baja prioridad”.

- **Exposición de información sensible**
  - Enriquecimiento que añada:
    - Detalles internos (nombres de host sensibles, rutas internas, identificadores de sistemas).
    - Datos personales innecesarios.
  - Consecuencia:
    - Mayor impacto en caso de acceso no autorizado a reportes, tickets o dashboards.

- **Escalado de privilegios indirecto**
  - Playbook con permisos más amplios de lo necesario sobre:
    - Sistemas de autenticación.
    - Directorios de identidad.
    - Fuentes de datos sensibles.
  - Consecuencia:
    - Un compromiso del entorno de ejecución del playbook podría convertirse en un punto de **elevación de privilegios**.

- **Ataques de denegación de servicio (DoS) al flujo de análisis**
  - Inyección de grandes volúmenes de eventos:
    - Logs con tamaños extremos.
    - Campos sobredimensionados o con contenido inesperado.
  - Consecuencia:
    - Degradación de rendimiento o caída del servicio de enriquecimiento.
    - Pérdida de visibilidad justo durante un incidente.

> **Advertencia operativa (especialmente para analistas junior)**  
> Este playbook es una herramienta de apoyo al análisis.  
> **No debe utilizarse como única fuente de verdad.**  
> La ausencia de señales enriquecidas **no implica** ausencia de compromiso.

---

## 7. Controles y principios de diseño (alto nivel)

*(Resumen para guiar la implementación; los detalles técnicos se definirán en el diseño e implementación de código y tests.)*

- **Validación estricta de entrada**
  - Esquemas explícitos para los eventos de autenticación con:
    - Tipos, formatos y longitudes máximas por campo.
  - Rechazo o marcado de:
    - Eventos con campos inesperados.
    - Eventos con tamaños excesivos o malformados.

- **Mínimo privilegio**
  - El playbook solo puede:
    - Leer las fuentes de datos estrictamente necesarias.
    - Consumir APIs de enriquecimiento mediante cuentas/roles de acceso limitado.

- **Logging estructurado y seguro**
  - Registro de:
    - Eventos procesados y resultados de enriquecimiento.
    - Errores de parsing/validación.
    - Fallos de dependencias externas.
  - Formato apto para SIEM:
    - Estructurado (por ejemplo JSON).
    - Sin secretos ni datos excesivamente sensibles.

- **Separación entre análisis y respuesta**
  - El playbook:
    - Solo enriquece y etiqueta.
    - No ejecuta cambios en sistemas productivos.
  - Cualquier acción posterior debe ser:
    - Tomada por un analista humano, o
    - Encapsulada en flujos de respuesta separados y auditados.

- **Resiliencia y manejo de errores**
  - Timeouts y reintentos controlados para llamadas externas.
  - Fallback seguro:
    - Si falla el enriquecimiento, el evento sigue disponible para análisis humano con marca de error.
    - No se descartan silenciosamente eventos.

---

## 8. Mantenimiento y revisiones

Este threat model debe revisarse y actualizarse cuando:

- Se añadan nuevas fuentes de datos o integraciones externas.
- Se extienda el playbook para realizar acciones de respuesta activa.
- Cambien las políticas internas de seguridad, de gestión de identidades o de manejo de datos.