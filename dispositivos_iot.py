"""Inventario ficticio IoT. No se conecta a equipos físicos."""
from database import transaccion_db

OPERACIONES = {
    'Cerradura': {'abrir': 'Abierta', 'cerrar': 'Cerrada', 'reportar': None},
    'Sensor': {'activar': 'Detectando', 'detener': 'En espera', 'reportar': None},
    'Monitoreo': {'iniciar': 'Monitoreando', 'detener': 'Detenido', 'reportar': None},
}
INICIALES = [
    ('IOT-001', 'Cerradura electrónica', 'Cerradura', 'Laboratorio', 'Cerrada', 'Restringido'),
    ('IOT-002', 'Sensor de acceso', 'Sensor', 'Entrada principal', 'En espera', 'Interno'),
    ('IOT-003', 'Equipo de monitoreo', 'Monitoreo', 'Área tecnológica', 'Detenido', 'Restringido'),
]


def inicializar_iot():
    """Migración idempotente: conserva configuraciones existentes."""
    with transaccion_db() as c:
        c.execute('''CREATE TABLE IF NOT EXISTS dispositivos_iot (
            id INTEGER PRIMARY KEY, codigo TEXT UNIQUE NOT NULL, nombre TEXT NOT NULL,
            tipo TEXT NOT NULL, ubicacion TEXT NOT NULL,
            estado TEXT NOT NULL DEFAULT 'Habilitado' CHECK(estado IN ('Habilitado','Deshabilitado')),
            estado_operativo TEXT NOT NULL, nivel_acceso TEXT NOT NULL CHECK(nivel_acceso IN ('Publico','Interno','Restringido')),
            confiable INTEGER NOT NULL DEFAULT 1 CHECK(confiable IN (0,1)))''')
        c.execute('''CREATE TABLE IF NOT EXISTS permisos_dispositivos (
            dispositivo_id INTEGER REFERENCES dispositivos_iot(id), operacion TEXT NOT NULL,
            PRIMARY KEY(dispositivo_id,operacion))''')
        c.execute('''CREATE TABLE IF NOT EXISTS relaciones_usuario_dispositivo (
            usuario_id INTEGER REFERENCES usuarios(id), dispositivo_id INTEGER REFERENCES dispositivos_iot(id),
            PRIMARY KEY(usuario_id,dispositivo_id))''')
        c.execute('''CREATE TABLE IF NOT EXISTS eventos_iot (
            id INTEGER PRIMARY KEY, usuario_id INTEGER, dispositivo_id INTEGER,
            tipo_solicitante TEXT NOT NULL, operacion TEXT NOT NULL, resultado TEXT NOT NULL,
            regla TEXT NOT NULL, motivo TEXT NOT NULL, fecha_hora TEXT NOT NULL)''')
        for datos in INICIALES:
            cursor = c.execute('INSERT OR IGNORE INTO dispositivos_iot(codigo,nombre,tipo,ubicacion,estado_operativo,nivel_acceso) VALUES(?,?,?,?,?,?)', datos)
            if cursor.rowcount:
                did = cursor.lastrowid
                c.executemany('INSERT INTO permisos_dispositivos VALUES(?,?)', [(did, op) for op in OPERACIONES[datos[2]]])
                # Asignación inicial solo a técnicos activos de prueba existentes.
                if datos[2] != 'Monitoreo':
                    c.execute("INSERT INTO relaciones_usuario_dispositivo SELECT id, ? FROM usuarios WHERE rol='Técnico' AND estado='Activo'", (did,))
        # Migración única: agrega reportar a cerraduras existentes sin restaurar permisos revocados después.
        c.execute('CREATE TABLE IF NOT EXISTS migraciones_iot(nombre TEXT PRIMARY KEY)')
        if c.execute("INSERT OR IGNORE INTO migraciones_iot VALUES('cerradura_reportar_78')").rowcount:
            c.execute("INSERT OR IGNORE INTO permisos_dispositivos SELECT id,'reportar' FROM dispositivos_iot WHERE tipo='Cerradura'")


def obtener_dispositivos():
    """Devuelve el inventario con permisos y responsables, sin exponer secretos."""
    with transaccion_db() as c:
        filas = []
        for d in c.execute('SELECT * FROM dispositivos_iot ORDER BY id'):
            item = dict(d)
            item['permisos'] = [r[0] for r in c.execute('SELECT operacion FROM permisos_dispositivos WHERE dispositivo_id=? ORDER BY operacion',(d['id'],))]
            item['responsables'] = [r[0] for r in c.execute('SELECT usuario_id FROM relaciones_usuario_dispositivo WHERE dispositivo_id=?',(d['id'],))]
            filas.append(item)
        return filas
