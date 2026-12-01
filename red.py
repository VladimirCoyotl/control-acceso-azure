"""Inventario de red ficticio y políticas persistentes. No configura interfaces reales."""
from database import transaccion_db
from dispositivos_iot import inicializar_iot

VLANS = [(10,'Administración'),(20,'Profesores'),(30,'Estudiantes'),(40,'IoT'),(50,'Servidores')]
EQUIPOS = [(1,10,10,'Equipo administrativo',None),(2,20,10,'Equipo de profesores',None),(3,30,10,'Equipo de estudiantes',None),(4,40,10,'Cerradura electrónica','IOT-001'),(5,40,11,'Sensor de acceso','IOT-002'),(6,40,12,'Equipo de monitoreo','IOT-003'),(7,50,10,'Servidor académico',None),(8,50,20,'Servidor administrativo',None),(9,50,30,'Servidor de monitoreo',None)]
# Prioridad ascendente; las denegaciones explícitas preceden a los permisos.
REGLAS = [('ACL-001',30,10,None,'ANY',None,0,'Estudiantes aislados de administración'),('ACL-002',40,10,None,'ANY',None,0,'IoT aislado de administración'),('ACL-005',30,50,8,'ANY',None,0,'Servidor administrativo protegido'),('ACL-008',40,50,8,'ANY',None,0,'IoT sin acceso administrativo'),('ACL-003',20,50,7,'TCP',443,1,'Servicio académico autorizado'),('ACL-004',10,50,None,'TCP',443,1,'Consulta administrativa de servidores'),('ACL-006',30,50,7,'TCP',443,1,'Consulta académica de estudiantes'),('ACL-007',40,50,9,'TCP',443,1,'Servicio de monitoreo autorizado')]

def inicializar_red():
    """Crea inventario y reglas sin sobrescribir configuraciones existentes."""
    inicializar_iot()
    with transaccion_db() as c:
        c.execute('CREATE TABLE IF NOT EXISTS vlan(id INTEGER PRIMARY KEY,nombre TEXT NOT NULL,subred TEXT NOT NULL UNIQUE,estado INTEGER NOT NULL DEFAULT 1 CHECK(estado IN (0,1)))')
        c.execute('CREATE TABLE IF NOT EXISTS equipos_red(id INTEGER PRIMARY KEY,vlan_id INTEGER NOT NULL REFERENCES vlan(id),nombre TEXT NOT NULL,direccion_ip TEXT UNIQUE NOT NULL,dispositivo_iot_id INTEGER REFERENCES dispositivos_iot(id),estado INTEGER NOT NULL DEFAULT 1 CHECK(estado IN (0,1)))')
        c.execute('CREATE TABLE IF NOT EXISTS reglas_acl(id TEXT PRIMARY KEY,vlan_origen INTEGER REFERENCES vlan(id),vlan_destino INTEGER REFERENCES vlan(id),equipo_destino_id INTEGER REFERENCES equipos_red(id),protocolo TEXT NOT NULL,puerto INTEGER,permitido INTEGER NOT NULL CHECK(permitido IN (0,1)),descripcion TEXT NOT NULL,prioridad INTEGER NOT NULL,estado INTEGER NOT NULL DEFAULT 1 CHECK(estado IN (0,1)))')
        c.execute('CREATE TABLE IF NOT EXISTS eventos_red(id INTEGER PRIMARY KEY,usuario_id INTEGER,equipo_origen_id INTEGER,equipo_destino_id INTEGER,protocolo TEXT,puerto INTEGER,resultado TEXT NOT NULL,regla TEXT NOT NULL,motivo TEXT NOT NULL,fecha_hora TEXT NOT NULL)')
        for n,nombre in VLANS:
            c.execute('INSERT OR IGNORE INTO vlan(id,nombre,subred) VALUES(?,?,?)',(n,nombre,f'192.168.{n}.0/24'))
        for i,v,h,nombre,codigo in EQUIPOS:
            d=c.execute('SELECT id FROM dispositivos_iot WHERE codigo=?',(codigo,)).fetchone()
            c.execute('INSERT OR IGNORE INTO equipos_red(id,vlan_id,nombre,direccion_ip,dispositivo_iot_id) VALUES(?,?,?,?,?)',(i,v,nombre,f'192.168.{v}.{h}',d[0] if d else None))
        for prioridad,r in enumerate(REGLAS,1):
            c.execute('INSERT OR IGNORE INTO reglas_acl(id,vlan_origen,vlan_destino,equipo_destino_id,protocolo,puerto,permitido,descripcion,prioridad) VALUES(?,?,?,?,?,?,?,?,?)',(*r,prioridad*10))

def obtener_vlan():
    with transaccion_db() as c:
        return [dict(r) for r in c.execute('SELECT * FROM vlan ORDER BY id')]

def obtener_equipos():
    with transaccion_db() as c:
        return [dict(r) for r in c.execute('SELECT e.*,v.nombre AS segmento FROM equipos_red e JOIN vlan v ON v.id=e.vlan_id ORDER BY e.id')]

def obtener_reglas_acl():
    with transaccion_db() as c:
        return [dict(r) for r in c.execute('SELECT * FROM reglas_acl ORDER BY prioridad,id')]
