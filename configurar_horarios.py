
from database import obtener_usuarios, actualizar_horario_usuario


# Horarios iniciales de prueba para cada rol
HORARIOS_POR_ROL = {
    "Administrador": ("00:00", "23:59"),
    "Profesor": ("07:00", "20:00"),
    "Técnico": ("08:00", "18:00"),
    "Estudiante": ("07:00", "21:00"),
    "Auditor": ("09:00", "17:00")
}


def configurar_horarios():

    # Obtener todos los usuarios registrados
    """Ejecuta la operación configurar horarios dentro de este módulo."""
    usuarios = obtener_usuarios()

    # Recorrer los usuarios individualmente
    for usuario in usuarios:

        # Conservar los horarios que ya fueron configurados
        if usuario["horario_inicio"] and usuario["horario_fin"]:
            print(f"Horario existente: {usuario['nombre']}")
            continue

        # Buscar el horario correspondiente al rol
        horario = HORARIOS_POR_ROL.get(usuario["rol"])

        # No asignar horarios a roles desconocidos
        if horario is None:
            print(f"Rol desconocido: {usuario['rol']}")
            continue

        # Separar la hora de inicio y la hora de fin
        inicio, fin = horario

        # Actualizar el horario en la base de datos
        actualizado = actualizar_horario_usuario(
            usuario["id"],
            inicio,
            fin
        )

        # Mostrar el resultado de la operacion
        if actualizado:
            print(f"{usuario['nombre']}: {inicio} - {fin}")
        else:
            print(f"Error al actualizar: {usuario['nombre']}")


# Ejecutar solamente cuando se inicia este archivo directamente
if __name__ == "__main__":
    configurar_horarios()
