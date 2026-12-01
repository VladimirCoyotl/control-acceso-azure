
# Sistema de Control de Acceso Institucional

## Descripción

Plataforma web desarrollada como proyecto académico para
la gestión de identidades, autenticación, autorización,
segmentación de red y auditoría de seguridad.

El sistema integra diferentes modelos de control de acceso
en un entorno institucional simulado.

## Estado del proyecto

- Versión: 7.9
- Validación de seguridad: 7.10 completada localmente.
- Despliegue en Microsoft Azure: pendiente.

## Tecnologías utilizadas

- Python
- Flask
- SQLite
- HTML5
- CSS3
- Jinja2
- Flask-WTF
- Cryptography
- Git y GitHub

## Funcionalidades

### Gestión de identidades

- Registro y consulta de usuarios.
- Modificación de identidades.
- Asignación de roles y departamentos.
- Activación y desactivación de cuentas.
- Eliminación lógica de usuarios.

### Motor de autorización

Evaluación de solicitudes mediante tres modelos:

- RBAC: control de acceso basado en roles.
- ABAC: control de acceso basado en atributos.
- ReBAC: control de acceso basado en relaciones.

Cada decisión incluye su resultado, regla aplicada
y motivo de autorización o denegación.

### Autenticación y seguridad

- Autenticación mediante correo y contraseña.
- Almacenamiento de contraseñas mediante hashes.
- Segundo factor de autenticación TOTP.
- Cifrado de secretos MFA.
- Validación y revocación de sesiones.
- Protección CSRF.
- Restricción de intentos de autenticación.

### Dispositivos IoT

Simulación de operaciones sobre:

- Cerradura electrónica.
- Sensor de acceso.
- Equipo de monitoreo.

Las operaciones se evalúan mediante políticas de
autorización y relaciones de responsabilidad.

No se controlan dispositivos físicos.

### Segmentación de red

Simulación de cinco VLAN institucionales:

| VLAN | Segmento |
| --- | --- |
| 10 | Administración |
| 20 | Profesores |
| 30 | Estudiantes |
| 40 | IoT |
| 50 | Servidores |

El motor ACL evalúa las comunicaciones entre equipos
mediante reglas de acceso y denegación predeterminada.

### Auditoría

- Historial centralizado de acontecimientos.
- Registro de decisiones de autorización.
- Registro de autenticación y administración.
- Registro de operaciones IoT y ACL.
- Estadísticas de actividad.
- Filtros de búsqueda.
- Consulta individual de eventos.
- Exportación de registros en CSV.
- Protección contra modificación y eliminación ordinaria.

## Roles del sistema

| Rol | Responsabilidad |
| --- | --- |
| Administrador | Gestión de identidades y configuración |
| Profesor | Operaciones académicas autorizadas |
| Técnico | Operación de equipos asignados |
| Estudiante | Consulta de recursos autorizados |
| Auditor | Consulta de registros y reportes |

Los permisos efectivos dependen también de los atributos,
las relaciones y las políticas aplicables.

## Arquitectura

```mermaid
flowchart TD
    U[Usuario] --> W[Interfaz web]
    W --> F[Flask]
    F --> A[Autenticación y MFA]
    F --> M[Motor de autorización]
    M --> RB[RBAC]
    M --> AB[ABAC]
    M --> RE[ReBAC]
    F --> I[Motor IoT]
    F --> R[Motor ACL]
    A --> DB[(SQLite)]
    M --> DB
    I --> DB
    R --> DB
    F --> AU[Auditoría]
    AU --> DB
```

## Estructura del proyecto

```text
control-acceso-azure/
├── app.py
├── database.py
├── autenticacion.py
├── mfa.py
├── permisos.py
├── motor_autorizacion.py
├── reglas_autorizacion.py
├── condiciones_autorizacion.py
├── relaciones_autorizacion.py
├── dispositivos_iot.py
├── politicas_iot.py
├── red.py
├── motor_acl.py
├── auditoria.py
├── crear_admin.py
├── crear_recursos.py
├── crear_dispositivos.py
├── crear_red.py
├── configurar_horarios.py
├── preparar_entrega.py
├── templates/
├── static/
├── test_*.py
├── requirements.txt
├── .gitignore
└── README.md
```

## Instalación local en Windows

Crear un entorno virtual:

```powershell
py -m venv .venv
```

Activar el entorno:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned
.\.venv\Scripts\Activate.ps1
```

Instalar las dependencias:

```powershell
python -m pip install -r requirements.txt
```

## Variables de entorno

| Variable | Propósito |
| --- | --- |
| FLASK_SECRET_KEY | Protección de sesiones Flask |
| MFA_ENCRYPTION_KEY | Cifrado de secretos MFA |
| CONTROL_ACCESO_DB | Ruta alternativa de la base SQLite |
| HTTPS_ONLY | Exigir cookies seguras cuando vale 1 |

Generar una clave de sesión local:

```powershell
$env:FLASK_SECRET_KEY = python -c "import secrets; print(secrets.token_hex(32))"
```

Crear una clave MFA únicamente si no existe previamente:

```powershell
$rutaClave = Join-Path $HOME 'cas-mfa.key'

if (-not (Test-Path $rutaClave)) {
    python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())" |
        Set-Content -Encoding ascii $rutaClave
}

$env:MFA_ENCRYPTION_KEY = (Get-Content $rutaClave -Raw).Trim()
```

La clave MFA debe conservarse entre ejecuciones.
No debe sustituirse si existen usuarios con MFA configurado.

## Inicialización de una base de demostración

El proyecto incluye un script para generar una base de datos
independiente con una cuenta administrativa inicial.

```powershell
python preparar_entrega.py
```

El script solicita las credenciales de la cuenta y crea
el archivo entrega.db sin sobrescribir la base de desarrollo.

Para seleccionar esta base:

```powershell
$env:CONTROL_ACCESO_DB = Join-Path (Get-Location).Path 'entrega.db'
```

La cuenta administrativa deberá configurar su segundo
factor de autenticación desde el módulo Seguridad.

## Ejecución local

```powershell
python app.py
```

Acceder desde el navegador:

http://127.0.0.1:5000

## Pruebas automatizadas

```powershell
python -m unittest discover -v
```

La versión 7.9 cuenta con 54 pruebas automatizadas.

Los escenarios evaluados incluyen:

- Gestión de identidades.
- Autenticación y sesiones.
- Autorización RBAC, ABAC y ReBAC.
- Autenticación multifactor.
- Operaciones IoT.
- Segmentación de red y ACL.
- Protección de registros de auditoría.

## Validación de seguridad

El apartado 7.10 contempla 15 casos de prueba manuales,
incluyendo accesos autorizados y denegados, restricciones
administrativas, relaciones de responsabilidad, horarios,
aislamiento de red y protección de registros.

Las pruebas se realizaron en un entorno académico controlado.

## Seguridad del repositorio

No se incluyen:

- Bases de datos.
- Respaldos.
- Entornos virtuales.
- Claves criptográficas.
- Credenciales.
- Archivos de configuración privada.
- Resultados internos de pruebas.

Las credenciales se configuran fuera del código fuente.

## Despliegue en Microsoft Azure

La arquitectura propuesta contempla:

- Azure App Service.
- Azure SQL Database.
- Variables de entorno administradas.
- Control de acceso mediante Azure IAM.

La configuración y validación del despliegue se encuentran
pendientes.

## Alcance y limitaciones

El proyecto está destinado a fines académicos.

- Los dispositivos IoT y las comunicaciones de red
  corresponden a simulaciones.
- Las fechas de auditoría se almacenan y muestran en UTC.
- La protección de registros SQLite no impide cambios
  realizados por quien controla completamente el archivo.
- Algunas operaciones administrativas y sus registros
  utilizan transacciones independientes.
- El sistema no constituye una solución certificada
  para entornos de producción.

## Contexto académico

Proyecto académico de control de acceso y seguridad,
desarrollado para demostrar la integración de mecanismos
de autenticación, autorización y auditoría.
