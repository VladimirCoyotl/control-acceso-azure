
from database import agregar_recurso, obtener_recursos, crear_tablas


# Catálogo de recursos ficticios para pruebas
RECURSOS_INICIALES = [
    (
        "Laboratorio de informatica",
        "Laboratorio de uso academico",
        "Informatica"
    ),
    (
        "Expedientes academicos",
        "Registros academicos de estudiantes",
        "Servicios escolares"
    ),
    (
        "Servidor institucional",
        "Infraestructura tecnologica institucional",
        "Tecnologia"
    ),
    (
        "Reportes de auditoria",
        "Informes de seguridad y cumplimiento",
        "Auditoria"
    ),
    (
        "Material academico",
        "Material educativo para profesores y estudiantes",
        "Academico"
    )
]


def crear_recursos_iniciales():
    """Ejecuta la operación crear recursos iniciales dentro de este módulo."""
    crear_tablas()

    existentes = {
        recurso["nombre"]
        for recurso in obtener_recursos()
    }

    for nombre, descripcion, departamento in RECURSOS_INICIALES:

        if nombre in existentes:
            print(f"Ya existe: {nombre}")
            continue

        recurso_id = agregar_recurso(
            nombre,
            descripcion,
            departamento
        )

        print(f"Recurso creado: {nombre} | ID: {recurso_id}")


if __name__ == "__main__":
    crear_recursos_iniciales()
