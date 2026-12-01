from database import existe_relacion


# REBAC-001: Verificar si el profesor es responsable del recurso
def profesor_responsable(usuario, recurso, solicitud):

    # Esta restriccion solamente aplica a profesores
    """REBAC-001: Verificar si el profesor es responsable del recurso"""
    if usuario["rol"] != "Profesor":
        return True

    # Obtener los identificadores del usuario y del recurso
    usuario_id = usuario["id"]
    recurso_id = recurso["id"]

    # Consultar si existe la relacion de responsable
    return existe_relacion(
        usuario_id,
        recurso_id,
        "responsable"
    )

# Catalogo de condiciones ReBAC disponibles
RELACIONES_DISPONIBLES = {
    "profesor_responsable": profesor_responsable
}

# Evaluar las relaciones configuradas en una politica
def evaluar_relaciones(regla, usuario, recurso, solicitud):

    # Obtener las relaciones requeridas por la politica
    """Evaluar las relaciones configuradas en una politica"""
    relaciones = regla.get("relaciones", [])

    # Recorrer cada relacion requerida
    for nombre in relaciones:

        # Buscar la funcion correspondiente en el catalogo
        funcion = RELACIONES_DISPONIBLES.get(nombre)

        # Denegar si la relacion configurada es desconocida
        if funcion is None:
            return False, f"Relacion desconocida: {nombre}."

        # Comprobar si el usuario cumple la relacion requerida
        if not funcion(usuario, recurso, solicitud):
            return False, f"Relacion incumplida: {nombre}."

    # Todas las relaciones requeridas se cumplen
    return True, "Todas las relaciones configuradas se cumplen."