"""Auditoría central: conserva las fuentes originales y captura identidad histórica."""
import csv
import io
from database import transaccion_db

FUENTES = {'autorizacion': ('decisiones_autorizacion','decision','fecha_decision'), 'iot': ('eventos_iot','resultado','fecha_hora'), 'red': ('eventos_red','resultado','fecha_hora')}

def inicializar_auditoria():
    # Las migraciones son repetibles y no eliminan registros anteriores.
    with transaccion_db() as c:
        c.execute('''CREATE TABLE IF NOT EXISTS eventos_auditoria (
        id INTEGER PRIMARY KEY AUTOINCREMENT, fecha_hora TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        usuario_id INTEGER, usuario_nombre TEXT, rol TEXT, modulo TEXT NOT NULL,
        tipo_evento TEXT NOT NULL, recurso TEXT, operacion TEXT, resultado TEXT NOT NULL,
        regla TEXT, motivo TEXT, detalles TEXT)''')
        for tabla, resultado, fecha in FUENTES.values():
            # Captura histórica separada para no alterar las decisiones originales.
            c.execute('''CREATE TABLE IF NOT EXISTS identidad_evento (fuente TEXT, evento_id INTEGER,
            nombre TEXT, rol TEXT, PRIMARY KEY(fuente, evento_id))''')
            c.execute(f'''CREATE TRIGGER IF NOT EXISTS captura_{tabla} AFTER INSERT ON {tabla}
            BEGIN INSERT INTO identidad_evento SELECT '{tabla}', NEW.id, nombre, rol FROM usuarios WHERE id=NEW.usuario_id; END''')
        for tabla in ['eventos_auditoria','identidad_evento']+[x[0] for x in FUENTES.values()]:
            for accion in ('UPDATE','DELETE'):
                c.execute(f'''CREATE TRIGGER IF NOT EXISTS proteger_{tabla}_{accion} BEFORE {accion} ON {tabla}
                BEGIN SELECT RAISE(ABORT,'Registro de auditoría protegido'); END''')

def registrar_evento(usuario, modulo, operacion, resultado='PERMITIDO', recurso='Sistema', motivo='', regla='', detalles=''):
    # Solo se reciben campos explícitos; nunca formularios completos ni secretos.
    with transaccion_db() as c:
        c.execute('''INSERT INTO eventos_auditoria(usuario_id,usuario_nombre,rol,modulo,tipo_evento,recurso,operacion,resultado,regla,motivo,detalles)
        VALUES(?,?,?,?,?,?,?,?,?,?,?)''', (usuario['id'] if usuario else None, usuario['nombre'] if usuario else None, usuario['rol'] if usuario else None,modulo,operacion,recurso,operacion,resultado,regla,motivo,detalles))

def obtener_eventos(filtros=None):
    # UNION lógico en Python: cada fuente mantiene su identificador propio.
    filtros=filtros or {}
    with transaccion_db() as c:
        filas=[dict(r, fuente='general') for r in c.execute('SELECT * FROM eventos_auditoria')]
        for fuente,(tabla,resultado,fecha) in FUENTES.items():
            recurso={'autorizacion':"(SELECT nombre FROM recursos WHERE id=e.recurso_id)", 'iot':"(SELECT nombre FROM dispositivos_iot WHERE id=e.dispositivo_id)", 'red':"(SELECT nombre FROM equipos_red WHERE id=e.equipo_destino_id)"}[fuente]
            operacion='e.operacion' if fuente!='red' else "e.protocolo || ' ' || COALESCE(e.puerto,'')"
            detalles={'autorizacion':"'Recurso ID: ' || COALESCE(e.recurso_id,'?')",'iot':"'Dispositivo ID: ' || COALESCE(e.dispositivo_id,'?')",'red':"'Origen ID: ' || COALESCE(e.equipo_origen_id,'?') || ' / Destino ID: ' || COALESCE(e.equipo_destino_id,'?')"}[fuente]
            sql=f'''SELECT e.id,e.usuario_id,i.nombre AS usuario_nombre,i.rol,e.{fecha} AS fecha_hora,
            '{fuente}' AS modulo,{recurso} AS recurso,{operacion} AS operacion,e.{resultado} AS resultado,e.regla,e.motivo,{detalles} AS detalles
            FROM {tabla} e LEFT JOIN identidad_evento i ON i.fuente=? AND i.evento_id=e.id'''
            filas.extend(dict(r,fuente=fuente) for r in c.execute(sql,(tabla,)))
    def coincide(e):
        for k in ('modulo','resultado'):
            if filtros.get(k) and e[k]!=filtros[k]: return False
        for k in ('recurso','usuario'):
            valor=e.get('recurso') if k=='recurso' else f"{e.get('usuario_id')} {e.get('usuario_nombre') or ''}"
            if filtros.get(k) and filtros[k].casefold() not in str(valor).casefold(): return False
        dia=e['fecha_hora'][:10]
        return not (filtros.get('desde') and dia<filtros['desde'] or filtros.get('hasta') and dia>filtros['hasta'])
    return sorted((e for e in filas if coincide(e)),key=lambda e:e['fecha_hora'].replace('T',' '),reverse=True)

def exportar_eventos_csv(eventos):
    # Evita interpretar texto de usuario como fórmula al abrir el CSV.
    salida=io.StringIO(); campos=['fuente','id','fecha_hora','usuario_id','usuario_nombre','rol','modulo','recurso','operacion','resultado','regla','motivo','detalles']
    w=csv.writer(salida); w.writerow(campos)
    for e in eventos:
        valores=[str(e.get(k) if e.get(k) is not None else '') for k in campos]
        w.writerow(["'"+v if v.lstrip().startswith(('=','+','-','@')) or v.startswith(('\t','\r','\n')) else v for v in valores])
    return salida.getvalue()
