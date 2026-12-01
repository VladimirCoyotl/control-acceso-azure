
from datetime import datetime, timezone
from database import obtener_usuario_por_id, obtener_recurso_por_id
from permisos import PERMISOS_POR_ROL, tiene_permiso
from reglas_autorizacion import obtener_regla
from condiciones_autorizacion import evaluar_condiciones
from relaciones_autorizacion import evaluar_relaciones
from database import registrar_decision




# Construir una solicitud de autorización
def crear_solicitud(usuario_id, recurso_id, operacion, contexto=None):

    """Construir una solicitud de autorización"""
    return {
        "usuario_id": usuario_id,
        "recurso_id": recurso_id,
        "operacion": operacion,
        "fecha_hora": datetime.now(timezone.utc).isoformat(),
        "contexto": contexto if contexto is not None else {}
    }



# Construir el resultado de una evaluación de autorización
def crear_decision(permitido, regla, motivo):

    """Construir el resultado de una evaluación de autorización"""
    return {
        "permitido": permitido,
        "decision": "PERMITIDO" if permitido else "DENEGADO",
        "regla": regla,
        "motivo": motivo,
        "fecha_hora": datetime.now(timezone.utc).isoformat()
    }



# Evaluacion secuencial: identidad, recurso, RBAC, ABAC y ReBAC.
# El primer requisito incumplido determina la denegacion.
def _evaluar_solicitud(solicitud):
    """El primer requisito incumplido determina la denegacion."""
    usuario_id = solicitud.get("usuario_id")

    usuario = obtener_usuario_por_id(usuario_id)

    # Verificar la existencia del usuario
    if usuario is None:
        return crear_decision(
            False,
            "AUT-001",
            "La identidad solicitante no existe."
        )

    # Verificar el estado del usuario
    if usuario["estado"] != "Activo":
        return crear_decision(
            False,
            "AUT-002",
            "La cuenta del usuario esta deshabilitada."
        )

    # Obtener el recurso solicitado
    recurso_id = solicitud.get("recurso_id")

    recurso = obtener_recurso_por_id(recurso_id)

    # Verificar la existencia del recurso
    if recurso is None:
        return crear_decision(
            False,
            "AUT-003",
            "El recurso solicitado no existe."
        )

    # Verificar el estado del recurso
    if recurso["estado"] != "Activo":
        return crear_decision(
            False,
            "AUT-004",
            "El recurso solicitado esta inactivo."
        )

    # Buscar la politica de autorizacion
    operacion = solicitud.get("operacion")

    regla = obtener_regla(recurso["nombre"], operacion)

    # Denegacion por defecto
    if regla is None:
        return crear_decision(
            False,
            "AUT-000",
            "No existe una politica para el recurso y la operacion."
        )

    # Validar el rol
    rol = usuario["rol"]

    if rol not in PERMISOS_POR_ROL:
        return crear_decision(
            False,
            "AUT-005",
            "El rol del usuario no es valido."
        )

    # Verificar los roles autorizados por la politica
    if rol not in regla["roles"]:
        return crear_decision(
            False,
            regla["id"],
            "El rol del usuario no esta autorizado."
        )

    # Validar el permiso requerido
    permiso = regla["permiso"]

    if not tiene_permiso(rol, permiso):
        return crear_decision(
            False,
            regla["id"],
            f"El usuario no tiene el permiso requerido: {permiso}."
        )

    # Evaluar las condiciones adicionales de la politica
    condiciones_validas, motivo = evaluar_condiciones(
        regla, usuario, recurso, solicitud
    )

    if not condiciones_validas:
        return crear_decision(
            False,
            regla["id"],
            motivo
        )

    # Evaluar las relaciones ReBAC
    relaciones_validas, motivo = evaluar_relaciones(
        regla, usuario, recurso, solicitud
    )

    # Denegar si alguna relacion requerida no se cumple
    if not relaciones_validas:
        return crear_decision(
            False,
            regla["id"],
            motivo
        )

    # Autorizar si se cumplen todos los requisitos
    return crear_decision(
        True,
        regla["id"],
        "El usuario cumple los requisitos de RBAC, ABAC y ReBAC."
    )




# Evaluar y registrar una solicitud de autorizacion
def evaluar_solicitud(solicitud):

    # Obtener la decision del motor
    """Evaluar y registrar una solicitud de autorizacion"""
    decision = _evaluar_solicitud(solicitud)

    # Registrar la solicitud y su resultado
    registrar_decision(solicitud, decision)

    # Devolver la decision
    return decision

