
from datetime import datetime, time
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError


# ==========================================================
# ABAC-001: Verificar coincidencia de departamentos
# ==========================================================

def mismo_departamento(usuario, recurso, solicitud):

    # Obtener el departamento del usuario y del recurso
    """Ejecuta la operación mismo departamento dentro de este módulo."""
    departamento_usuario = usuario["departamento"]
    departamento_recurso = recurso["departamento"]

    # Devuelve True si ambos departamentos coinciden
    return departamento_usuario == departamento_recurso


# ==========================================================
# ABAC-002: Restriccion de departamento para estudiantes
# ==========================================================

def departamento_estudiante(usuario, recurso, solicitud):

    # Esta condicion solamente aplica a estudiantes
    """Ejecuta la operación departamento estudiante dentro de este módulo."""
    if usuario["rol"] != "Estudiante":
        return True

    # Reutilizar la funcion de comparacion de departamentos
    return mismo_departamento(usuario, recurso, solicitud)


# ==========================================================
# ABAC-003: Verificar el horario autorizado del usuario
# Aplica obligatoriamente a todos los roles
# ==========================================================

def horario_autorizado(usuario, recurso, solicitud):

    """Ejecuta la operación horario autorizado dentro de este módulo."""
    try:

        # Obtener el horario autorizado desde los datos del usuario
        horario_inicio = usuario["horario_inicio"]
        horario_fin = usuario["horario_fin"]

        # Denegar si el usuario no tiene un horario configurado
        if not horario_inicio or not horario_fin:
            return False

        # Convertir los horarios almacenados como texto
        # en objetos de tipo time
        inicio = time.fromisoformat(horario_inicio)
        fin = time.fromisoformat(horario_fin)

        # Los horarios almacenados deben ser horas locales
        if inicio.tzinfo is not None or fin.tzinfo is not None:
            return False

        # Verificar que el intervalo de horario sea valido
        if inicio >= fin:
            return False

        # Obtener la fecha y hora registrada en la solicitud
        fecha_solicitud = datetime.fromisoformat(
            solicitud["fecha_hora"]
        )

        # Denegar si la fecha no contiene una zona horaria valida
        if fecha_solicitud.utcoffset() is None:
            return False

        # Convertir la fecha UTC a la hora local de Puebla
        hora_actual = fecha_solicitud.astimezone(
            ZoneInfo("America/Mexico_City")
        ).time()

        # Permitir la condicion si la solicitud se encuentra
        # dentro del horario autorizado
        return inicio <= hora_actual < fin

    except (ValueError, TypeError, KeyError, IndexError,
            ZoneInfoNotFoundError, OverflowError):

        # Denegar por defecto si los atributos son incorrectos,
        # faltan datos o no se encuentra la zona horaria
        return False


# ==========================================================
# ABAC-004: Estado de la cuenta
# Esta politica se encuentra implementada directamente
# en motor_autorizacion.py mediante la regla AUT-002
# ==========================================================


# ==========================================================
# ABAC-005: Verificar la confianza del dispositivo
# ==========================================================

def dispositivo_confiable(usuario, recurso, solicitud):

    # Los recursos publicos e internos no requieren
    # un dispositivo confiable para cumplir esta condicion
    """Ejecuta la operación dispositivo confiable dentro de este módulo."""
    if recurso["clasificacion"] in ("Publico", "Interno"):
        return True

    # Denegar si la clasificacion del recurso es desconocida
    if recurso["clasificacion"] != "Restringido":
        return False

    # Obtener los atributos contextuales de la solicitud
    contexto = solicitud.get("contexto", {})

    # Verificar que el contexto sea un diccionario
    if not isinstance(contexto, dict):
        return False

    # Los recursos restringidos requieren que el dispositivo
    # este marcado explicitamente como confiable
    return contexto.get("dispositivo_confiable") is True


# ==========================================================
# Catalogo de condiciones disponibles
# Relaciona el nombre de cada condicion con su funcion
# ==========================================================

CONDICIONES_DISPONIBLES = {
    "mismo_departamento": mismo_departamento,
    "departamento_estudiante": departamento_estudiante,
    "horario_autorizado": horario_autorizado,
    "dispositivo_confiable": dispositivo_confiable
}


# ==========================================================
# Condiciones globales de autorizacion
# Se evaluan independientemente de la politica del recurso
# ==========================================================

CONDICIONES_GLOBALES = (
    "horario_autorizado",
    "dispositivo_confiable"
)


# ==========================================================
# Evaluador de condiciones ABAC
# Ejecuta las condiciones globales y las especificas
# de cada politica de autorizacion
# ==========================================================

def evaluar_condiciones(regla, usuario, recurso, solicitud):

    # Obtener las condiciones especificas de la politica
    """Ejecuta la operación evaluar condiciones dentro de este módulo."""
    condiciones_politica = regla.get("condiciones", [])

    # Combinar las condiciones globales con las especificas
    condiciones = list(CONDICIONES_GLOBALES)

    # Agregar las condiciones especificas sin duplicarlas
    for nombre in condiciones_politica:

        if nombre not in condiciones:
            condiciones.append(nombre)

    # Evaluar todas las condiciones correspondientes
    for nombre in condiciones:

        # Buscar la funcion en el catalogo
        funcion = CONDICIONES_DISPONIBLES.get(nombre)

        # Denegar si la condicion no existe
        if funcion is None:
            return False, f"Condicion desconocida: {nombre}."

        # Ejecutar la funcion y verificar su resultado
        if not funcion(usuario, recurso, solicitud):
            return False, f"Condicion incumplida: {nombre}."

    # Todas las condiciones fueron evaluadas correctamente
    return True, "Todas las condiciones configuradas se cumplen."
