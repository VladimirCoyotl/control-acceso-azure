# Políticas de autorización para los recursos del sistema (clave: (recurso, operación))
REGLAS_AUTORIZACION = {

    # Permite consultar el laboratorio a roles académicos, técnicos y administrativos
    ("Laboratorio de informatica", "consultar"): {
        "id": "POL-001",
        "roles": ["Administrador", "Profesor", "Técnico", "Estudiante"],
        "permiso": "consultar_laboratorio"
    },

    # Restringe la administración del laboratorio a Administrador y Técnico
    ("Laboratorio de informatica", "administrar"): {
        "id": "POL-002",
        "roles": ["Administrador", "Técnico"],
        "permiso": "administrar_laboratorio"
    },

    # Permite consultar expedientes académicos solo a Administrador y Profesor
    ("Expedientes academicos", "consultar"): {
        "id": "POL-003",
        "roles": ["Administrador", "Profesor"],
        "permiso": "consultar_expedientes"
    },

    # Limita la edición de expedientes académicos exclusivamente a Administrador
    ("Expedientes academicos", "editar"): {
        "id": "POL-004",
        "roles": ["Administrador"],
        "permiso": "editar_expedientes"
    },

    # Permite consultar el estado/acceso del servidor institucional a Administrador y Técnico
    ("Servidor institucional", "consultar"): {
        "id": "POL-005",
        "roles": ["Administrador", "Técnico"],
        "permiso": "consultar_servidor"
    },

    # Permite administrar el servidor institucional a Administrador y Técnico
    ("Servidor institucional", "administrar"): {
        "id": "POL-006",
        "roles": ["Administrador", "Técnico"],
        "permiso": "administrar_servidor"
    },

    # Restringe la consulta de reportes de auditoría a Administrador y Auditor
    ("Reportes de auditoria", "consultar"): {
        "id": "POL-007",
        "roles": ["Administrador", "Auditor"],
        "permiso": "consultar_reportes"
    },

    # Permite consultar material académico a Administrador, Profesor y Estudiante
    ("Material academico", "consultar"): {
        "id": "POL-008",
        "roles": ["Administrador", "Profesor", "Estudiante"],
        "permiso": "consultar_material",
        "condiciones": ["departamento_estudiante"]
    },

    # Permite editar material académico a Administrador y Profesor
    ("Material academico", "editar"): {
        "id": "POL-009",
        "roles": ["Administrador", "Profesor"],
        "permiso": "editar_material",
        "condiciones": ["mismo_departamento"],
        "relaciones": ["profesor_responsable"]
    },}


# Obtener la política correspondiente a un recurso y operación; devuelve None si no existe
def obtener_regla(recurso, operacion):
    """Obtener la política correspondiente a un recurso y operación; devuelve None si no existe"""
    return REGLAS_AUTORIZACION.get((recurso, operacion))