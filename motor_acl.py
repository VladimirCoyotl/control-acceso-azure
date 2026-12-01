"""Evaluador de solicitudes ficticias; nunca transmite paquetes de red."""
from database import transaccion_db
from permisos import tiene_permiso
from condiciones_autorizacion import horario_autorizado
from motor_autorizacion import crear_solicitud, crear_decision

SERVICIOS={'HTTPS':('TCP',443),'SSH':('TCP',22),'DNS':('UDP',53),'ICMP':('ICMP',None)}
ORIGENES={'Profesor':{20},'Estudiante':{30},'Técnico':{40,50}}

def origen_autorizado(rol,vlan):
    return rol=='Administrador' or vlan in ORIGENES.get(rol,set())

def coincide_regla(r,o,d,protocolo,puerto):
    """Compara atributos de red, no el rol de quien ejecuta la simulación."""
    return (r['vlan_origen']==o['vlan_id'] and r['vlan_destino']==d['vlan_id'] and (r['equipo_destino_id'] is None or r['equipo_destino_id']==d['id']) and r['protocolo'] in ('ANY',protocolo) and (r['puerto'] is None or r['puerto']==puerto))

def evaluar_comunicacion(uid,oid,did,servicio):
    solicitud=crear_solicitud(uid,None,'simular_red')
    protocolo,puerto=SERVICIOS.get(servicio,(None,None))
    pasos=[]
    with transaccion_db() as c:
        c.execute('BEGIN IMMEDIATE')
        u=c.execute('SELECT * FROM usuarios WHERE id=?',(uid,)).fetchone()
        def equipo(i):
            r=c.execute('SELECT e.*,v.nombre AS segmento,v.estado AS vlan_activa,d.estado AS iot_estado FROM equipos_red e JOIN vlan v ON v.id=e.vlan_id LEFT JOIN dispositivos_iot d ON d.id=e.dispositivo_iot_id WHERE e.id=?',(i,)).fetchone()
            return dict(r) if r else None
        o,d=equipo(oid),equipo(did)
        def decidir(ok,regla,motivo):
            decision=crear_decision(ok,regla,motivo)
            c.execute('INSERT INTO eventos_red(usuario_id,equipo_origen_id,equipo_destino_id,protocolo,puerto,resultado,regla,motivo,fecha_hora) VALUES(?,?,?,?,?,?,?,?,?)',(uid,oid,did,protocolo,puerto,decision['decision'],regla,motivo,solicitud['fecha_hora']))
            return dict(decision,origen=o,destino=d,servicio=servicio,protocolo=protocolo,puerto=puerto,pasos=pasos)
        def verificar(nombre,ok):
            pasos.append(dict(nombre=nombre,ok=bool(ok)))
            return ok
        if not verificar('Identidad activa',u and u['estado']=='Activo'):
            return decidir(False,'RED-AUTH','Identidad no autenticada o inactiva.')
        if not verificar('Permiso de simulación',tiene_permiso(u['rol'],'simular_red')):
            return decidir(False,'RED-RBAC','Tu rol no puede simular comunicaciones.')
        if not verificar('Horario autorizado',horario_autorizado(u,None,solicitud)):
            return decidir(False,'RED-HORARIO','Fuera del horario autorizado.')
        if not verificar('Equipos distintos y servicio válido',o and d and oid!=did and protocolo):
            return decidir(False,'RED-VALID','Origen, destino o servicio inválido.')
        if not verificar('Origen autorizado para el rol',origen_autorizado(u['rol'],o['vlan_id'])):
            return decidir(False,'RED-ORIGEN','Tu rol no puede representar esta VLAN de origen.')
        if not verificar('Equipos y VLAN activos',all(e['estado'] and e['vlan_activa'] and (e['dispositivo_iot_id'] is None or e['iot_estado']=='Habilitado') for e in (o,d))):
            return decidir(False,'RED-ESTADO','Equipo, VLAN o dispositivo IoT inactivo.')
        for r in c.execute('SELECT * FROM reglas_acl WHERE estado=1 ORDER BY prioridad,id'):
            if coincide_regla(r,o,d,protocolo,puerto):
                verificar('Acción de '+r['id'],r['permitido'])
                return decidir(bool(r['permitido']),r['id'],r['descripcion'])
        verificar('Regla ACL aplicable',False)
        return decidir(False,'ACL-000','Sin regla aplicable: denegación por defecto.')
