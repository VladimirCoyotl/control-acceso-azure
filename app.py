import os
import hashlib
from cryptography.fernet import InvalidToken
import mfa
import autenticacion as auth
import sqlite3
import re
from datetime import time, datetime
from zoneinfo import ZoneInfo
from condiciones_autorizacion import horario_autorizado, CONDICIONES_GLOBALES
from database import actualizar_clasificacion_recurso, obtener_relaciones, agregar_relacion, eliminar_relacion
from motor_autorizacion import crear_decision
from functools import wraps
from flask import Flask, render_template, request, redirect, url_for, session, g, abort
from flask_wtf.csrf import CSRFProtect
from database import (crear_tablas, agregar_columna_password_hash, agregar_usuario,
                      obtener_usuarios, obtener_usuario_por_id, actualizar_usuario,
                      autenticar_usuario)
from permisos import tiene_permiso, PERMISOS_POR_ROL
from database import obtener_recursos, obtener_recurso_por_id, agregar_atributos_abac
from motor_autorizacion import crear_solicitud, evaluar_solicitud
from reglas_autorizacion import REGLAS_AUTORIZACION









# Crea la instancia principal de la aplicación Flask
app = Flask(__name__)

# Configura la clave secreta desde variables de entorno y endurece las cookies de sesión
# (HttpOnly evita acceso desde JS, SameSite='Lax' mitiga CSRF, Secure exige HTTPS cuando HTTPS_ONLY='1')
app.config.update(SECRET_KEY=os.environ['FLASK_SECRET_KEY'], SESSION_COOKIE_HTTPONLY=True,
                  SESSION_COOKIE_SAMESITE='Lax', SESSION_COOKIE_SECURE=os.getenv('HTTPS_ONLY') == '1')

# Habilita la protección global contra ataques CSRF en formularios/peticiones
csrf = CSRFProtect(app)

# Inicializa las tablas de la base de datos y asegura la columna para el hash de contraseña
crear_tablas()
agregar_columna_password_hash()
agregar_atributos_abac()
mfa.inicializar_mfa()
from dispositivos_iot import inicializar_iot, obtener_dispositivos, OPERACIONES
from politicas_iot import evaluar_solicitud_iot
inicializar_iot()
from red import inicializar_red, obtener_vlan, obtener_equipos, obtener_reglas_acl
from motor_acl import evaluar_comunicacion, origen_autorizado, SERVICIOS
inicializar_red()
from auditoria import inicializar_auditoria, registrar_evento, obtener_eventos, exportar_eventos_csv
from database import transaccion_db
from flask import Response
inicializar_auditoria()

def obtener_usuario_actual():
    """Recupera y valida al usuario autenticado a partir de la sesión actual."""
    usuario_id = session.get('usuario_id')
    if usuario_id is None:
        return None
    usuario = obtener_usuario_por_id(usuario_id)
    # Si el usuario no existe, está inactivo o tiene un rol inválido, limpia la sesión
    if usuario is None or usuario['estado'] != 'Activo' or usuario['rol'] not in PERMISOS_POR_ROL:
        session.clear()
        return None
    if not auth.sesion_valida(session.get('auth_token'), usuario):
        session.clear()
        return None
    return usuario


@app.before_request
def cargar_identidad():

    """Carga la identidad de sesión para esta petición, antes de ejecutar la ruta."""
    g.identidad_solicitante = session.get("usuario_id")

    g.usuario = obtener_usuario_actual()
    if g.usuario is None and g.identidad_solicitante is not None:
        # Conservar ID únicamente para registrar una cuenta deshabilitada; nunca autorizar una sesión inválida.
        previo = obtener_usuario_por_id(g.identidad_solicitante)
        if previo is None or previo["estado"] == "Activo":
            g.identidad_solicitante = None

@app.context_processor
def contexto_identidad():
    """Inyecta `usuario_actual` y `tiene_permiso` automáticamente en todas las plantillas Jinja2."""
    return dict(usuario_actual=g.get("usuario"), tiene_permiso=tiene_permiso)


def requiere_identidad(*permisos, administrador=False):
    """Decorador que exige sesión activa, rol Administrador (opcional) y todos los permisos indicados."""
    def decorar(funcion):
        @wraps(funcion)
        def protegida(*args, **kwargs):
            # Redirige al login si no hay un usuario válido en la petición
            """Ejecuta la operación protegida dentro de este módulo."""
            if g.usuario is None:
                return redirect(url_for('login'))
            rol = g.usuario['rol']
            # Devuelve 403 (Prohibido) si falta el rol de Administrador o algún permiso requerido
            if (administrador and rol != 'Administrador') or not all(tiene_permiso(rol, p) for p in permisos):
                # Calculamos los roles habilitados desde la matriz real, sin duplicar reglas.
                roles = [r for r in PERMISOS_POR_ROL if (not administrador or r == 'Administrador') and all(tiene_permiso(r, p) for p in permisos)]
                g.detalle_denegacion = dict(modelo='RBAC', roles=roles, permisos=permisos)
                abort(403, description=f'Tu rol ({rol}) no cumple los requisitos de esta operación.')
            # El reloj se obtiene del servidor; ningún rol queda exento.
            solicitud = crear_solicitud(g.usuario["id"], None, request.endpoint)
            if not horario_autorizado(g.usuario, None, solicitud):
                g.detalle_denegacion = dict(modelo="ABAC", horario=True)
                abort(403, description="Fuera del horario autorizado.")
            return funcion(*args, **kwargs)
        return protegida
    return decorar


@app.route('/')
@requiere_identidad()
def inicio():
    """Ruta principal del panel; requiere únicamente estar autenticado."""
    return render_template('index.html')


@app.route('/login', methods=['GET', 'POST'])
def login():
    """Gestiona el inicio de sesión mediante correo y contraseña."""
    if request.method == 'POST':
        correo = request.form.get('correo', '').strip()
        contrasena = request.form.get('contrasena', '')
        # Limita la longitud de la contraseña a 256 caracteres antes de autenticar
        clave = hashlib.sha256(correo.casefold().encode()).hexdigest()
        if not mfa.limitar('password:'+clave, 10):
            registrar_evento(None, 'autenticacion', 'Inicio de sesión', 'DENEGADO', motivo='Límite de intentos')
            return render_template('login.html', error='Demasiados intentos. Espera cinco minutos.'), 429
        usuario = autenticar_usuario(correo, contrasena) if len(contrasena) <= 256 else None
        if usuario is not None and usuario['rol'] in PERMISOS_POR_ROL:
            if not horario_autorizado(usuario, None, crear_solicitud(usuario["id"], None, "login")):
                registrar_evento(usuario, "autenticacion", "Inicio de sesión", "DENEGADO", motivo="Fuera de horario")
                session.clear()
                return render_template("login.html", error="Fuera del horario autorizado."), 403
            # Regenera/limpia la sesión para evitar fijación de sesión y guarda el ID del usuario
            auth.revocar(session.get('auth_token'), session.get('desafio_mfa'))
            session.clear()
            if mfa.habilitado(usuario['id']):
                session['desafio_mfa'] = mfa.crear_desafio(usuario, 'login')
                return redirect(url_for('verificar_mfa'))
            establecer_sesion(usuario)
            return redirect(url_for('inicio'))
        # Responde con estado 401 (No autorizado) y mensaje genérico para no revelar qué falló
        registrar_evento(None, 'autenticacion', 'Inicio de sesión', 'DENEGADO', motivo='Credenciales incorrectas')
        return render_template('login.html', error='Credenciales incorrectas'), 401
    return render_template('login.html')


@app.post('/logout')
def logout():
    """Cierra la sesión del usuario limpiando los datos de sesión y redirige al login."""
    registrar_evento(g.usuario, 'autenticacion', 'Cerrar sesión')
    auth.revocar(session.get('auth_token'), session.get('desafio_mfa'))
    session.clear()
    return redirect(url_for('login'))



# MFA: las páginas de configuración y verificación nunca conceden permisos por sí mismas.
def establecer_sesion(usuario, segundo_factor=False):
    """Solo esta función establece una identidad completamente autenticada."""
    token = auth.crear_sesion(usuario, segundo_factor)
    session.clear()
    session['usuario_id'] = usuario['id']
    session['auth_token'] = token
    registrar_evento(usuario, 'autenticacion', 'Inicio de sesión', motivo='MFA verificado' if segundo_factor else 'Contraseña verificada')
    if segundo_factor:
        registrar_evento(usuario, 'autenticacion', 'Verificar MFA')


@app.after_request
def proteger_respuestas_auth(respuesta):
    """Evita que el navegador conserve páginas con secretos de configuración."""
    if request.endpoint in ('login', 'verificar_mfa', 'configurar_mfa', 'seguridad') or (request.endpoint or '').startswith('auditoria_'):
        respuesta.headers['Cache-Control'] = 'no-store'
    return respuesta


@app.get('/seguridad')
@requiere_identidad()
def seguridad():
    """Muestra el estado del segundo factor del usuario actual."""
    return render_template('seguridad.html', habilitado=mfa.habilitado(g.usuario['id']))


@app.route('/mfa/configurar', methods=['GET','POST'])
@requiere_identidad()
def configurar_mfa():
    """Requiere contraseña reciente y confirmación TOTP antes de activar MFA."""
    usuario = g.usuario
    if mfa.habilitado(usuario['id']):
        return redirect(url_for('seguridad'))
    error = None
    if request.method == 'POST':
        if request.form.get('accion') == 'iniciar':
            if not mfa.limitar('alta:'+str(usuario['id'])):
                return render_template('configurar_mfa.html', error='Espera cinco minutos.'), 429
            if not autenticar_usuario(usuario['correo'], request.form.get('contrasena','')[:257]):
                return render_template('configurar_mfa.html', error='Contraseña incorrecta.'), 401
            try:
                session['alta_mfa'] = mfa.crear_desafio(usuario, 'alta')
            except (KeyError, ValueError):
                return render_template('configurar_mfa.html', error='Falta configurar la clave de cifrado del servidor.'), 503
        elif request.form.get('accion') == 'confirmar':
            try:
                if mfa.limitar('totp:'+str(usuario['id'])) and mfa.consumir_desafio(session.get('alta_mfa'), usuario, 'alta', request.form.get('codigo','')):
                    establecer_sesion(usuario, True)
                    return redirect(url_for('seguridad'))
            except (KeyError, ValueError, InvalidToken):
                abort(503)
            error = 'Código incorrecto, expirado o límite de intentos alcanzado.'
    d = mfa.consultar_desafio(session.get('alta_mfa'), 'alta')
    secreto = None
    if d and d['usuario_id'] == usuario['id'] and d['huella'] == mfa.huella(usuario):
        try:
            secreto = mfa.cifrador().decrypt(d['secreto'].encode()).decode()
        except (KeyError, ValueError, InvalidToken):
            abort(503)
    return render_template('configurar_mfa.html', secreto=secreto, error=error)


@app.route('/mfa/verificar', methods=['GET','POST'])
def verificar_mfa():
    """Una contraseña correcta solo inicia un desafío; el código completa la sesión."""
    token = session.get('desafio_mfa')
    d = mfa.consultar_desafio(token, 'login')
    if not d:
        session.clear()
        return render_template('login.html', error='Desafío expirado. Inicia sesión nuevamente.'), 401
    usuario = obtener_usuario_por_id(d['usuario_id'])
    if not usuario or usuario['estado'] != 'Activo' or usuario['rol'] not in PERMISOS_POR_ROL or d['huella'] != mfa.huella(usuario) or not horario_autorizado(usuario, None, crear_solicitud(usuario['id'], None, 'login')):
        auth.revocar(None, token)
        session.clear()
        return render_template('login.html', error='Autenticación no disponible.'), 403
    if request.method == 'POST':
        try:
            if mfa.limitar('totp:'+str(usuario['id'])) and mfa.consumir_desafio(token, usuario, 'login', request.form.get('codigo','')):
                establecer_sesion(usuario, True)
                return redirect(url_for('inicio'))
        except (KeyError, ValueError, InvalidToken):
            abort(503)
        registrar_evento(usuario, 'autenticacion', 'Verificar MFA', 'DENEGADO', motivo='Código inválido o expirado')
        return render_template('verificar_mfa.html', error='Código incorrecto, expirado, reutilizado o límite alcanzado.'), 401
    return render_template('verificar_mfa.html')

@app.route('/usuarios')
@requiere_identidad('consultar_usuarios')
def usuarios():
    """Lista los usuarios registrados si el usuario actual tiene permiso para consultarlos."""
    return render_template('usuarios.html', usuarios=obtener_usuarios())


def datos_formulario():
    """Extrae y valida los campos comunes de los formularios de creación y edición de usuarios."""
    nombre, correo, rol, estado, departamento = (
        request.form.get(k, '').strip() for k in ('nombre', 'correo', 'rol', 'estado', 'departamento')
    )
    if not nombre or len(nombre) > 150 or not departamento or len(departamento) > 150:
        raise ValueError('Nombre y departamento son obligatorios (máximo 150 caracteres).')
    # Validación básica de formato y longitud para el correo electrónico sin espacios
    if len(correo) > 254 or correo.count('@') != 1 or not all(correo.split('@')) or any(c.isspace() for c in correo):
        raise ValueError('Correo inválido.')
    if rol not in PERMISOS_POR_ROL or estado not in ('Activo', 'Inactivo'):
        raise ValueError('Rol o estado inválido.')
    return nombre, correo, rol, estado, departamento


def horarios_formulario():
    """Valida un intervalo local del mismo día, obligatorio en ambos formularios."""
    inicio, fin = (request.form.get(k, '') for k in ('horario_inicio', 'horario_fin'))
    if not all(re.fullmatch(r'[0-9]{2}:[0-9]{2}', h) for h in (inicio, fin)):
        raise ValueError('Introduce ambos horarios en formato HH:MM.')
    if time.fromisoformat(inicio) >= time.fromisoformat(fin):
        raise ValueError('La hora inicial debe ser anterior a la final.')
    return dict(horario_inicio=inicio, horario_fin=fin)


def validar_password(password):
    """Valida que la contraseña cumpla con la longitud mínima (12) y máxima (256) permitida."""
    if not 12 <= len(password) <= 256:
        raise ValueError('La contraseña debe tener entre 12 y 256 caracteres.')


@app.route('/usuarios/nuevo', methods=['GET', 'POST'])
@requiere_identidad('registrar_usuario', 'asignar_roles', 'cambiar_estado', administrador=True)
def nuevo_usuario():
    """Crea un nuevo usuario tras validar los datos del formulario y la contraseña inicial."""
    if request.method == 'POST':
        try:
            datos = datos_formulario()
            password = request.form.get('contrasena', '')
            validar_password(password)
            agregar_usuario(*datos, contrasena=password, **horarios_formulario())
            registrar_evento(g.usuario, "administracion", "Registrar usuario", recurso=datos[0])
            return redirect(url_for('usuarios'))
        except ValueError as e:
            # Error de validación de entrada: devuelve estado 400 (Bad Request)
            return render_template('nuevo_usuario.html', error=str(e)), 400
        except sqlite3.IntegrityError:
            # Violación de restricción única (por ejemplo, correo duplicado): devuelve 409 (Conflict)
            return render_template('nuevo_usuario.html', error='El correo ya está registrado.'), 409
    return render_template('nuevo_usuario.html')


@app.route('/usuarios/editar/<int:id_usuario>', methods=['GET', 'POST'])
@requiere_identidad('editar_usuario', 'asignar_roles', 'cambiar_estado', administrador=True)
def editar_usuario(id_usuario):
    """Edita los datos, rol, estado o contraseña de un usuario existente."""
    usuario = obtener_usuario_por_id(id_usuario)
    if usuario is None:
        abort(404)
    if usuario["estado"] == "Eliminado":
        abort(403, description="Cuenta eliminada")
    if request.method == 'POST':
        try:
            datos = datos_formulario()
            # Evita que un administrador se quite su propio rol o desactive su propia cuenta
            if id_usuario == g.usuario['id'] and (datos[2] != 'Administrador' or datos[3] != 'Activo'):
                raise ValueError('No puedes desactivar tu propia cuenta administrativa ni cambiar su rol.')
            password = request.form.get('contrasena', '')
            if password:
                validar_password(password)
            # Si `password` está vacío, se pasa `None` para conservar el hash de contraseña actual
            horarios = horarios_formulario()
            if id_usuario == g.usuario["id"] and not horario_autorizado(horarios, None, crear_solicitud(id_usuario, None, "editar_usuario")):
                raise ValueError("Tu nuevo horario debe incluir la hora actual.")
            actualizar_usuario(id_usuario, *datos, contrasena=password or None, **horarios)
            registrar_evento(g.usuario, "administracion", "Modificar rol" if usuario["rol"] != datos[2] else "Modificar usuario", recurso=f"Usuario {id_usuario}", detalles=f"Rol: {usuario['rol']} → {datos[2]}; Estado: {usuario['estado']} → {datos[3]}; Horario: {usuario['horario_inicio']}-{usuario['horario_fin']} → {horarios['horario_inicio']}-{horarios['horario_fin']}")
            return redirect(url_for('usuarios'))
        except ValueError as e:
            return render_template('editar_usuario.html', usuario=usuario, error=str(e)), 400
        except sqlite3.IntegrityError:
            return render_template('editar_usuario.html', usuario=usuario, error='El correo ya está registrado.'), 409
    return render_template('editar_usuario.html', usuario=usuario)


@app.route('/permisos')
@requiere_identidad('consultar_permisos')
def permisos():
    """Muestra la matriz de permisos configurada por rol."""
    return render_template('permisos.html', roles=PERMISOS_POR_ROL)


@app.post('/usuarios/eliminar/<int:id_usuario>')
@requiere_identidad('eliminar_usuario', administrador=True)
def eliminar_usuario_ruta(id_usuario):
    """Baja lógica: conserva identidad histórica y revoca sesiones."""
    if id_usuario == g.usuario['id']:
        abort(403, description='No puedes eliminar tu propia cuenta.')
    with transaccion_db() as c:
        u=c.execute('SELECT * FROM usuarios WHERE id=?',(id_usuario,)).fetchone()
        if not u: abort(404)
        if u['estado']=='Eliminado': abort(409)
        c.execute("UPDATE usuarios SET estado='Eliminado' WHERE id=?",(id_usuario,))
        for tabla in ('sesiones_auth','desafios_mfa'):
            c.execute(f'DELETE FROM {tabla} WHERE usuario_id=?',(id_usuario,))
    registrar_evento(g.usuario,'administracion','Eliminar usuario',recurso=f'Usuario {id_usuario}',detalles=f"Estado anterior: {u['estado']}; nuevo: Eliminado")
    return redirect(url_for('usuarios'))


# Mostrar el catalogo de recursos
@app.route('/recursos')
@requiere_identidad()
def recursos():

    """Consulta el catálogo y las reglas para presentarlos en la interfaz."""
    catalogo = obtener_recursos()

    return render_template(
        'recursos.html',
        recursos=catalogo,
        reglas=REGLAS_AUTORIZACION
    )



# Evaluar el acceso a un recurso
@app.route('/recursos/<int:recurso_id>/<operacion>')
def acceder_recurso(recurso_id, operacion):

    # Recuperar la identidad desde la sesion
    """Evalúa y registra una solicitud de acceso; solo muestra el recurso si el motor autoriza."""
    usuario_id = g.identidad_solicitante

    # Construir el contexto desde el servidor
    contexto = {
        "origen": "web",
        "metodo": request.method,
        # Sin verificación real del equipo, se considera no confiable.
        "dispositivo_confiable": False
    }

    # Crear la solicitud de autorizacion
    solicitud = crear_solicitud(
        usuario_id,
        recurso_id,
        operacion,
        contexto
    )

    # Evaluar y registrar la decision
    try:
        decision = evaluar_solicitud(solicitud)

    except sqlite3.Error:
        app.logger.exception(
            "Error al evaluar o registrar la autorizacion"
        )
        abort(503)

    # Exigir una identidad autenticada
    if g.usuario is None:
        return redirect(url_for('login'))

    # Bloquear las solicitudes denegadas
    if not decision["permitido"]:
        # Mostrar la decisión real ya registrada, sin volver a evaluar ni conceder acceso.
        recurso = obtener_recurso_por_id(recurso_id)
        regla = REGLAS_AUTORIZACION.get((recurso['nombre'], operacion)) if recurso else None
        motivo = decision['motivo']
        modelo = 'ReBAC' if motivo.startswith('Relacion') else 'ABAC' if motivo.startswith('Condicion') or decision['regla'] == 'AUT-002' else 'RBAC' if motivo.startswith(('El rol', 'El usuario no tiene')) else 'Control de acceso'
        g.detalle_denegacion = dict(modelo=modelo, decision=decision, roles=regla['roles'] if regla else [], permisos=[regla['permiso']] if regla else [], horario='horario_autorizado' in motivo)
        abort(403, description=motivo)

    # Recuperar el recurso autorizado
    recurso = obtener_recurso_por_id(recurso_id)

    if recurso is None:
        abort(404)

    return render_template(
        'acceso_recurso.html',
        recurso=recurso,
        operacion=operacion,
        decision=decision
    )








# Las operaciones administrativas requieren rol y horario; POST protegido por CSRF.
@app.post('/recursos/<int:recurso_id>/clasificacion')
@requiere_identidad(administrador=True)
def clasificar_recurso(recurso_id):
    """Valida y actualiza la clasificación solicitada por un administrador."""
    if obtener_recurso_por_id(recurso_id) is None:
        abort(404)
    clasificacion = request.form.get('clasificacion')
    if clasificacion not in ('Publico', 'Interno', 'Restringido'):
        abort(400)
    actualizar_clasificacion_recurso(recurso_id, clasificacion)
    registrar_evento(g.usuario,"administracion","Modificar política",recurso=f"Recurso {recurso_id}",detalles=f"Clasificación nueva: {clasificacion}")
    return redirect(url_for('recursos'))


@app.route('/relaciones', methods=['GET', 'POST'])
@requiere_identidad(administrador=True)
def relaciones():
    """Gestiona relaciones de responsabilidad únicamente desde administración."""
    if request.method == 'POST':
        uid = request.form.get('usuario_id', type=int)
        rid = request.form.get('recurso_id', type=int)
        accion = request.form.get('accion')
        if uid is None or rid is None:
            abort(400)
        if accion == 'eliminar':
            if not eliminar_relacion(uid, rid):
                abort(404)
        elif accion == 'agregar':
            usuario = obtener_usuario_por_id(uid)
            recurso = obtener_recurso_por_id(rid)
            if not usuario or not recurso or usuario['rol'] != 'Profesor' or usuario['estado'] != 'Activo' or recurso['nombre'] != 'Material academico' or recurso['estado'] != 'Activo':
                abort(400)
            try:
                agregar_relacion(uid, rid)
            except sqlite3.IntegrityError:
                abort(409)
        else:
            abort(400)
        registrar_evento(g.usuario,'administracion','Modificar relación',recurso=f'Recurso {rid}',detalles=f'{accion}: usuario {uid}')
        return redirect(url_for('relaciones'))
    return render_template('relaciones.html', relaciones=obtener_relaciones(),
        profesores=[u for u in obtener_usuarios() if u['rol']=='Profesor' and u['estado']=='Activo'],
        recursos=[r for r in obtener_recursos() if r['nombre']=='Material academico' and r['estado']=='Activo'])


@app.get('/politicas')
@requiere_identidad('consultar_permisos')
def politicas():
    """Presenta las políticas existentes y las condiciones globales."""
    return render_template('politicas.html', reglas=REGLAS_AUTORIZACION, globales=CONDICIONES_GLOBALES)


@app.route('/solicitudes', methods=['GET', 'POST'])
@requiere_identidad()
def solicitudes():
    """Simula la decisión para la identidad de sesión, sin conceder acceso real."""
    decision = None
    if request.method == 'POST':
        rid = request.form.get('recurso_id', type=int)
        operacion = request.form.get('operacion', '')
        confianza = request.form.get('confianza')
        if rid is None or operacion not in ('consultar', 'editar', 'administrar') or confianza not in ('si', 'no'):
            abort(400)
        solicitud = crear_solicitud(g.usuario['id'], rid, operacion,
            {'origen': 'simulador', 'simulacion': True, 'dispositivo_confiable': confianza == 'si'})
        try:
            decision = evaluar_solicitud(solicitud)
        except sqlite3.Error:
            abort(503)
    return render_template('solicitudes.html', recursos=obtener_recursos(), decision=decision)


# Panel IoT: la identidad procede de la sesión validada, no del navegador.
@app.get('/dispositivos')
@requiere_identidad('consultar_dispositivos')
def dispositivos():
    inicializar_iot()
    return render_template('dispositivos.html', dispositivos=obtener_dispositivos(), operaciones=OPERACIONES,
                           tecnicos=[u for u in obtener_usuarios() if u['rol']=='Técnico'])


@app.post('/dispositivos/<int:dispositivo_id>/operar')
def operar_iot(dispositivo_id):
    # No se usa el decorador de horario aquí: el motor registra también las denegaciones.
    inicializar_iot()
    uid = g.usuario['id'] if g.usuario is not None else None
    origen = request.form.get('origen','usuario')
    operacion = request.form.get('operacion','')[:80]
    decision = evaluar_solicitud_iot(uid, dispositivo_id, operacion, origen)
    if uid is None:
        return redirect(url_for('login'))
    return render_template('resultado_iot.html', decision=decision, operacion=operacion), (200 if decision['permitido'] else 403)


@app.post('/dispositivos/<int:dispositivo_id>/configurar')
def configurar_iot(dispositivo_id):
    inicializar_iot()
    uid = g.usuario['id'] if g.usuario is not None else None
    cambios = dict(estado=request.form.get('estado'), nivel_acceso=request.form.get('nivel_acceso'),
                   confiable=int(request.form.get('confiable')=='1'), permisos=request.form.getlist('permisos'),
                   responsables=[int(x) for x in request.form.getlist('responsables') if x.isascii() and x.isdigit() and len(x)<10])
    decision = evaluar_solicitud_iot(uid, dispositivo_id, 'configurar', cambios=cambios)
    if uid is None:
        return redirect(url_for('login'))
    return render_template('resultado_iot.html', decision=decision, operacion='configurar'), (200 if decision['permitido'] else 403)


# Rutas de red: las solicitudes solo representan comunicaciones ficticias.
@app.get('/red')
@requiere_identidad('consultar_red')
def red_panel():
    inicializar_red()
    return render_template('red.html', vlans=obtener_vlan(), equipos=obtener_equipos())

@app.get('/red/acl')
@requiere_identidad('consultar_acl')
def red_acl():
    inicializar_red()
    return render_template('reglas_acl.html', reglas=obtener_reglas_acl(), equipos=obtener_equipos())

@app.route('/red/simular', methods=['GET','POST'])
@requiere_identidad('simular_red')
def red_simular():
    inicializar_red()
    equipos=obtener_equipos()
    if request.method=='POST':
        decision=evaluar_comunicacion(g.usuario['id'],request.form.get('origen',type=int),request.form.get('destino',type=int),request.form.get('servicio','')[:20])
        return render_template('resultado_acl.html',decision=decision), 200 if decision['permitido'] else 403
    return render_template('simulador_red.html', equipos=equipos, origenes=[e for e in equipos if origen_autorizado(g.usuario['rol'],e['vlan_id'])], servicios=SERVICIOS)

@app.errorhandler(403)
def prohibido(error):
    registrar_evento(g.get("usuario"), "administracion", request.endpoint or "Ruta", "DENEGADO", motivo=error.description)
    # Los detalles proceden exclusivamente de las comprobaciones del servidor.
    """Presenta el motivo de denegación sin cambiar la respuesta HTTP 403."""
    return render_template('denegado.html', motivo=error.description,
        detalle=g.get('detalle_denegacion', {}), hora_local=datetime.now(ZoneInfo('America/Mexico_City')).strftime('%H:%M')), 403


# Auditoría: todas las consultas se protegen con los permisos y horarios existentes.
def filtros_auditoria():
    return {k:request.args.get(k,'')[:150] for k in ('usuario','modulo','resultado','recurso','desde','hasta')}

@app.get('/auditoria')
@requiere_identidad('consultar_auditoria')
def auditoria_panel():
    registrar_evento(g.usuario,'auditoria','Consultar panel')
    eventos=obtener_eventos()
    from collections import Counter
    return render_template('auditoria.html', total=len(eventos), resultados=Counter(e['resultado'] for e in eventos), modulos=Counter(e['modulo'] for e in eventos), dias=Counter(e['fecha_hora'][:10] for e in eventos))

@app.get('/auditoria/eventos')
@requiere_identidad('consultar_auditoria')
def auditoria_eventos():
    filtros=filtros_auditoria(); eventos=obtener_eventos(filtros)
    pagina=max(1,request.args.get('pagina',1,type=int))
    registrar_evento(g.usuario,'auditoria','Consultar historial')
    return render_template('eventos_auditoria.html',eventos=eventos[(pagina-1)*50:pagina*50],total=len(eventos),pagina=pagina,filtros=filtros)

@app.get('/auditoria/eventos/<fuente>/<int:id_evento>')
@requiere_identidad('consultar_auditoria')
def auditoria_detalle(fuente,id_evento):
    evento=next((e for e in obtener_eventos() if e['fuente']==fuente and e['id']==id_evento),None)
    if evento is None: abort(404)
    registrar_evento(g.usuario,'auditoria','Consultar detalle',recurso=f'{fuente}/{id_evento}')
    return render_template('detalle_evento.html',evento=evento)

@app.get('/auditoria/exportar')
@requiere_identidad('exportar_auditoria')
def auditoria_exportar():
    filtros=filtros_auditoria(); eventos=obtener_eventos(filtros)
    registrar_evento(g.usuario,'auditoria','Exportar CSV',detalles=str(filtros))
    return Response('\ufeff'+exportar_eventos_csv(eventos),mimetype='text/csv',headers={'Content-Disposition':'attachment; filename=auditoria.csv','Cache-Control':'no-store'})

if __name__ == '__main__':
    # Ejecuta el servidor de desarrollo de Flask si se invoca directamente el archivo
    app.run()