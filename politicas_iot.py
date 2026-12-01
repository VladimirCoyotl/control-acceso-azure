"""Autorización de operaciones exclusivamente simuladas y registro atómico."""
from database import transaccion_db
from permisos import tiene_permiso
from condiciones_autorizacion import horario_autorizado
from motor_autorizacion import crear_solicitud, crear_decision
from dispositivos_iot import OPERACIONES


def evaluar_solicitud_iot(usuario_id, dispositivo_id, operacion, origen='usuario', cambios=None):
    """Evalúa identidad, RBAC, ABAC y ReBAC; registra incluso las denegaciones.
    La identidad se obtiene de la sesión en Flask, nunca del formulario.
    Un origen dispositivo representa una simulación supervisada, no autenticación de hardware.
    """
    solicitud = crear_solicitud(usuario_id, dispositivo_id, operacion)
    with transaccion_db() as c:
        # Bloquea escrituras concurrentes entre comprobación y cambio de estado.
        c.execute('BEGIN IMMEDIATE')
        u = c.execute('SELECT * FROM usuarios WHERE id=?',(usuario_id,)).fetchone()
        d = c.execute('SELECT * FROM dispositivos_iot WHERE id=?',(dispositivo_id,)).fetchone()
        def decidir(ok, regla, motivo):
            decision = crear_decision(ok, regla, motivo)
            c.execute('INSERT INTO eventos_iot(usuario_id,dispositivo_id,tipo_solicitante,operacion,resultado,regla,motivo,fecha_hora) VALUES(?,?,?,?,?,?,?,?)',
                      (usuario_id, dispositivo_id, origen, operacion, decision['decision'], regla, motivo, solicitud['fecha_hora']))
            return decision
        if not u or u['estado'] != 'Activo':
            return decidir(False,'IOT-AUTH','Identidad no autenticada o deshabilitada.')
        if not d:
            return decidir(False,'IOT-000','Dispositivo inexistente.')
        if not horario_autorizado(u,None,solicitud):
            return decidir(False,'IOT-ABAC-002','Fuera del horario autorizado.')
        if operacion == 'configurar' and origen == 'usuario' and cambios is not None:
            if not tiene_permiso(u['rol'],'configurar_iot'):
                return decidir(False,'IOT-RBAC','Solo Administrador puede modificar permisos IoT.')
            cambios = cambios or {}
            ops = cambios.get('permisos',[])
            responsables = cambios.get('responsables',[])
            if (not set(ops) <= set(OPERACIONES[d['tipo']]) or cambios.get('estado') not in ('Habilitado','Deshabilitado')
                or cambios.get('confiable') not in (0,1) or cambios.get('nivel_acceso') not in ('Publico','Interno','Restringido')
                or any(not c.execute("SELECT 1 FROM usuarios WHERE id=? AND rol='Técnico'",(uid,)).fetchone() for uid in responsables)):
                return decidir(False,'IOT-VALID','Configuración inválida.')
            c.execute('UPDATE dispositivos_iot SET estado=?,confiable=?,nivel_acceso=? WHERE id=?',(cambios['estado'],cambios['confiable'],cambios['nivel_acceso'],dispositivo_id))
            c.execute('DELETE FROM permisos_dispositivos WHERE dispositivo_id=?',(dispositivo_id,))
            c.executemany('INSERT INTO permisos_dispositivos VALUES(?,?)',[(dispositivo_id,op) for op in set(ops)])
            c.execute('DELETE FROM relaciones_usuario_dispositivo WHERE dispositivo_id=?',(dispositivo_id,))
            c.executemany('INSERT INTO relaciones_usuario_dispositivo VALUES(?,?)',[(uid,dispositivo_id) for uid in set(responsables)])
            return decidir(True,'IOT-CONFIG','Configuración y permisos actualizados.')
        if origen not in ('usuario','dispositivo'):
            return decidir(False,'IOT-000','Origen desconocido.')
        permiso = 'simular_iot' if origen == 'dispositivo' else ('abrir_cerradura' if d['tipo']=='Cerradura' else 'controlar_iot')
        if not tiene_permiso(u['rol'],permiso):
            roles = 'Administrador' if origen=='dispositivo' else ('Administrador, Profesor o Técnico' if d['tipo']=='Cerradura' else 'Administrador o Técnico')
            return decidir(False,'IOT-RBAC',f"Tu rol ({u['rol']}) no tiene el permiso {permiso}. Roles autorizados: {roles}.")
        if d['estado'] != 'Habilitado':
            return decidir(False,'IOT-ABAC-001','Dispositivo deshabilitado.')
        if d['nivel_acceso']=='Restringido' and not d['confiable']:
            return decidir(False,'IOT-ABAC-003','Dispositivo no confiable para nivel restringido.')
        if origen=='dispositivo' and operacion!='reportar':
            return decidir(False,'IOT-000','El dispositivo simulado solo puede reportar; no tiene acceso administrativo.')
        if operacion not in OPERACIONES[d['tipo']] or not c.execute('SELECT 1 FROM permisos_dispositivos WHERE dispositivo_id=? AND operacion=?',(dispositivo_id,operacion)).fetchone():
            return decidir(False,'IOT-PERM','Operación no permitida para este dispositivo.')
        if origen=='usuario' and u['rol']=='Técnico' and not c.execute('SELECT 1 FROM relaciones_usuario_dispositivo WHERE usuario_id=? AND dispositivo_id=?',(usuario_id,dispositivo_id)).fetchone():
            return decidir(False,'IOT-REBAC','El técnico no es responsable del dispositivo.')
        estado = OPERACIONES[d['tipo']][operacion]
        if estado is not None:
            c.execute('UPDATE dispositivos_iot SET estado_operativo=? WHERE id=?',(estado,dispositivo_id))
        return decidir(True,'IOT-OK','Políticas aplicables satisfechas. Operación simulada autorizada.')
