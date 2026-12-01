
# Permisos asignados a cada rol del sistema
PERMISOS_POR_ROL = {

    "Administrador": [
        # Gestion de identidades - 7.3
        "registrar_usuario",
        "consultar_usuarios",
        "editar_usuario",
        "cambiar_estado",
        "asignar_roles",
        "consultar_permisos",

        # Gestion de recursos - 7.4
        "consultar_laboratorio",
        "administrar_laboratorio",
        "consultar_expedientes",
        "editar_expedientes",
        "consultar_servidor",
        "administrar_servidor",
        "consultar_reportes",
        "consultar_material",
        "editar_material"
    ],

    "Profesor": [
        "consultar_permisos",
        "consultar_laboratorio",
        "consultar_expedientes",
        "consultar_material",
        "editar_material"
    ],

    "Técnico": [
        "consultar_permisos",
        "consultar_laboratorio",
        "administrar_laboratorio",
        "consultar_servidor",
        "administrar_servidor"
    ],

    "Estudiante": [
        "consultar_permisos",
        "consultar_laboratorio",
        "consultar_material"
    ],

    "Auditor": [
        "consultar_usuarios",
        "consultar_permisos",
        "consultar_reportes"
    ]
}


# Consultar los permisos asignados a un rol
def obtener_permisos(rol):
    """Consultar los permisos asignados a un rol"""
    return PERMISOS_POR_ROL.get(rol, [])

# Mostrar los permisos de un rol
def mostrar_permisos(rol):
    """Mostrar los permisos de un rol"""
    permisos = obtener_permisos(rol)

    if rol not in PERMISOS_POR_ROL:
        print("El rol no existe")
    else:
        print(permisos)



# Verificar si un rol tiene un permiso específico
def tiene_permiso(rol, permiso):
    """Verificar si un rol tiene un permiso específico"""
    permisos = obtener_permisos(rol)

    return permiso in permisos



# Mostrar si un rol tiene autorización para una operación
def verificar_acceso(rol, permiso):

    """Mostrar si un rol tiene autorización para una operación"""
    if tiene_permiso(rol, permiso):
        print("Acceso permitido")
    else:
        print("Acceso denegado")


# Permisos IoT: las operaciones también requieren las políticas del dispositivo.
for rol in PERMISOS_POR_ROL:
    PERMISOS_POR_ROL[rol].append('consultar_dispositivos')
for rol in ('Administrador','Profesor','Técnico'):
    PERMISOS_POR_ROL[rol].append('abrir_cerradura')
for rol in ('Administrador','Técnico'):
    PERMISOS_POR_ROL[rol].append('controlar_iot')
PERMISOS_POR_ROL['Administrador'].extend(['configurar_iot','simular_iot'])

# Permisos de interfaz de red; no sustituyen las ACL.
for rol in PERMISOS_POR_ROL:
    PERMISOS_POR_ROL[rol].append('consultar_red')
for rol in ('Administrador','Técnico','Auditor'):
    PERMISOS_POR_ROL[rol].append('consultar_acl')
for rol in ('Administrador','Profesor','Técnico','Estudiante'):
    PERMISOS_POR_ROL[rol].append('simular_red')

# Auditoría: lectura y exportación, nunca modificación de registros.
for rol in ('Administrador','Auditor'):
    PERMISOS_POR_ROL[rol].extend(['consultar_auditoria','exportar_auditoria'])
PERMISOS_POR_ROL['Administrador'].append('eliminar_usuario')
