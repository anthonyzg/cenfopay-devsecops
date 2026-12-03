# Justificación de umbrales de bloqueo y riesgos residuales · CenfoPay

> Este documento acompaña a `security/politica-umbrales.yml`. Cada número de la
> política debe tener aquí su razón. Se evalúa en el criterio 4 de la rúbrica del proyecto.

## 1. Contexto de riesgo de la aplicación
- Tipo de datos que maneja (ficticios en el curso, pero tratados como si fueran reales):
- Exposición (Internet / red interna / solo laboratorio):
- Marco de referencia aplicable (p. ej. PCI-DSS 6.2-6.3, Ley 8968, normativa SUGEF de TI):

## 2. Umbrales por herramienta
| Herramienta | Severidad | Umbral | Modo | Por qué este número (impacto, explotabilidad, ruido, costo de bloquear) |
|-------------|-----------|-------:|------|--------------------------------------------------------------------------|
| semgrep     | ERROR     | 0      |      |                                                                          |
| zap         | High      | 0      |      |                                                                          |
| zap         | Medium    |        |      |                                                                          |
| hadolint    | error     |        |      |                                                                          |
| trivy-so    | CRITICAL / HIGH |  |      |                                                                          |
| trivy-dependencias | CRITICAL / HIGH | |  |                                                                          |
| bandit      | HIGH      |        |      |                                                                          |
| gitleaks    | SECRETO   | 0      |      |                                                                          |
| endurecimiento | ALTA   |        |      |                                                                          |
| registros   | ALTA      | 0      |      |                                                                          |

## 3. Disparadores
| Evento | Qué corre | Por qué |
|--------|-----------|---------|
| pull_request a main | | |
| push a main | | |
| schedule semanal | | |
| workflow_dispatch | | |

### Incidente INC-001 · Credenciales expuestas en el historial de Git

| Campo | Detalle |
|---|---|
| Detectado | 2026-11-30 con Gitleaks sobre todo el historial (`bash scripts/escanear-local.sh secretos`): 6 hallazgos CRITICA. |
| Qué se filtró | Contraseña de la base de datos (QA y aplicación), token de integración con el proveedor (QA y aplicación) y la `SECRET_KEY` de Flask. |
| Dónde | `690e857`: `despliegue/credenciales-qa.env:2-3` · `1267d7d4`: `app/Dockerfile:22-23` y `app/cenfopay/config.py:10,13`. |
| Desde cuándo | 2026-11-11, desde la creación del repositorio. El commit `8400f8c` borró `credenciales-qa.env`, pero el archivo sigue legible en `690e857`: borrar no es revocar. |
| Impacto | Cualquiera con acceso al repositorio podía: (1) entrar a la base de datos y leer o cambiar cuentas y movimientos; (2) llamar a la API del proveedor haciéndose pasar por CenfoPay; (3) firmar cookies de sesión válidas con la `SECRET_KEY` y entrar como cualquier usuario, incluido el administrador. Además, en el Dockerfile la contraseña quedaba dentro de la imagen, visible con `docker inspect` o `docker history`. |
| 1. Revocar | `bash scripts/revocar-accesos.sh`: la credencial temporal de la base de datos se canceló y desapareció de PostgreSQL, el gafete (AppRole) anterior dejó de servir y la versión 1 de la `SECRET_KEY` se destruyó en Vault. Evidencia: `reportes/evidencia-revocacion-20261130-175358.txt`. El token de QA se da por revocado; en un sistema real se desactiva en el panel del proveedor. |
| 2. Rotar | `SECRET_KEY` nueva generada al azar en `.env` (nunca se sube a GitHub). Vault tomó el control de la contraseña de la base de datos y la rota sola cada 24 h; la rotación manual con `rotar-secreto.sh` mostró que la contraseña anterior es rechazada, la nueva funciona y la app responde HTTP 200 sin reiniciarse. Evidencia: `reportes/evidencia-rotacion-*.txt`. El pipeline usa contraseñas propias del environment `laboratorio` en GitHub. |
| 3. Investigar | En un sistema real: revisar desde el 2026-11-11 los accesos a la base de datos (conexiones de `cenfopay_app` desde IP desconocidas), las llamadas a la API del proveedor con ese token y las sesiones abiertas como administrador. En el laboratorio no hay registros de producción que revisar, así que no hay evidencia de uso ni de no uso. |
| 4. Limpiar | `config.py` ya no tiene contraseñas; `secretos.py` las lee de archivos en `/run/secrets` o de Vault. El contenedor recibe solo rutas (`DB_PASSWORD_FILE`, `SECRET_KEY_FILE`), nunca valores. Los registros tapan las contraseñas. Un hook pre-commit con Gitleaks bloquea commits con secretos. El historial no se reescribe: afectaría todas las copias del repositorio y no reemplaza la revocación, porque quien ya copió el secreto lo sigue teniendo. |
| 5. Anotar | Esta ficha. Las 6 huellas se registran en `.gitleaksignore` con referencia a INC-001 solo después de rotar y revocar, para que Gitleaks deje de reportarlas sin ocultar el caso. |
| Estado | Atendido (2026-12-03). Riesgo residual: los valores viejos siguen legibles en el historial, pero ya no sirven. |

## 4. Riesgos residuales (lo que queda abierto después de corregir)
| # | Riesgo | Origen (hallazgo/huella) | Por qué no se corrige ahora | Control compensatorio | Dueño | Revisión |
|---|--------|--------------------------|-----------------------------|-----------------------|-------|----------|
| 1 | Secretos en el código y en el historial de Git | Gitleaks (6), cenfopay-secreto-embebido (3), B105 (2) · triage fila 10 | Corresponde a la semana 4; borrar el texto no lo quita del historial | Valores ficticios del curso | Anthony Zuniga | Semana 4 |
| 2 | CVE del sistema operativo (53 filas ALTA, 13 CVE distintos) | trivy-so | Ninguno tiene corrección disponible | Usuario sin privilegios, disco de solo lectura, sin capacidades; escaneo semanal | Anthony Zuniga | Cada lunes (schedule) |
| 3 | CVE-2026-107494: denegación de servicio en OpenSSL por QUIC (nuevo) | a68f92fda08a3cd2, fb422d3d7b021510, 79734e33155893a5 | Sin corrección disponible | La app sirve HTTP con gunicorn y no usa QUIC; límites de memoria y CPU | Anthony Zuniga | Cada lunes (schedule) |
| 4 | Falta token CSRF en el login | ZAP 10202 · b6f1a375cd5556ef · triage fila 13 | Ninguna ruta usa todavía la sesión para autorizar | CSP con form-action 'self' limita formularios propios, pero no evita CSRF desde otro sitio | Anthony Zuniga | Al agregar autorización |
| 5 | movimientos() no comprueba quién pide la cuenta (CWE-639) | Revisión manual: no aparece en los reportes | Requiere diseñar la autorización | Puerto publicado solo en 127.0.0.1; datos ficticios | Anthony Zuniga | Semana 4 |
| 6 | apt-get disponible en la imagen | END-05 · 3be6417065f26aba | Viene con la imagen base Debian | Usuario sin privilegios y disco de solo lectura | Anthony Zuniga | Al cambiar la imagen base |
| 7 | Cabeceras de aislamiento y caché | ZAP 90004, 10049 | Gravedad BAJA e INFO | CORP same-origin y no-store en /api/ | Anthony Zuniga | Semana 4 |

## 5. Excepciones aprobadas
| Herramienta | ID | Justificación | Responsable | Vence |
|-------------|----|---------------|-------------|-------|
| endurecimiento | END-02 | GPG_KEY identifica una llave pública de la imagen oficial de Python; no es un secreto | Anthony Zuniga | 2026-12-31 |
| semgrep | useless-inner-function | Preventiva, recomendada por la guía: el aviso no apareció en mis fotos (0 antes, 0 después) | Anthony Zuniga | 2027-06-30 |
