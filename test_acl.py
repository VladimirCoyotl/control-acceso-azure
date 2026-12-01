"""Pruebas de red aisladas y reproducibles."""
import unittest
import test_autorizacion as anterior
from red import inicializar_red, obtener_vlan, obtener_equipos
from motor_acl import evaluar_comunicacion

class ACL(unittest.TestCase):
    setUp=anterior.Autorizacion.setUp
    login=anterior.Autorizacion.login
    def preparar(self):
        inicializar_red()
        self.db.agregar_usuario('Admin','red@example.test','Administrador','Activo','Academico',self.password,'07:00','20:00')
        return self.db.obtener_usuario_por_correo('red@example.test')['id']
    def test_politicas(self):
        uid=self.preparar()
        for o,d,s,regla,ok in [(3,1,'HTTPS','ACL-001',False),(5,1,'HTTPS','ACL-002',False),(2,7,'HTTPS','ACL-003',True),(1,8,'HTTPS','ACL-004',True),(3,8,'HTTPS','ACL-005',False),(3,7,'HTTPS','ACL-006',True),(5,9,'HTTPS','ACL-007',True),(5,8,'HTTPS','ACL-008',False),(2,7,'SSH','ACL-000',False)]:
            with self.subTest(regla=regla):
                r=evaluar_comunicacion(uid,o,d,s)
                self.assertEqual((r['regla'],r['permitido']),(regla,ok))
        with self.db.transaccion_db() as c:
            self.assertEqual(c.execute('SELECT count(*) FROM eventos_red').fetchone()[0],9)
    def test_origen_y_validacion(self):
        self.preparar(); uid=self.usuarios['estudiante']
        self.assertEqual(evaluar_comunicacion(uid,1,8,'HTTPS')['regla'],'RED-ORIGEN')
        self.assertEqual(evaluar_comunicacion(uid,3,99,'HTTPS')['regla'],'RED-VALID')
        self.assertEqual(evaluar_comunicacion(None,3,7,'HTTPS')['regla'],'RED-AUTH')
    def test_inventario(self):
        self.preparar(); inicializar_red()
        self.assertEqual(len(obtener_vlan()),5); self.assertEqual(len(obtener_equipos()),9)
    def test_iot_inactivo(self):
        uid=self.preparar()
        with self.db.transaccion_db() as c: c.execute("UPDATE dispositivos_iot SET estado='Deshabilitado' WHERE codigo='IOT-002'")
        self.assertEqual(evaluar_comunicacion(uid,5,9,'HTTPS')['regla'],'RED-ESTADO')
    def test_web(self):
        self.preparar(); c=self.app.test_client(); self.login(c)
        import re
        pagina=c.get('/red/simular'); self.assertEqual(pagina.status_code,200)
        token=re.search(rb'name="csrf_token"\s+value="([^"]+)"',pagina.data).group(1).decode()
        r=c.post('/red/simular',data=dict(origen=3,destino=7,servicio='HTTPS',csrf_token=token))
        self.assertEqual(r.status_code,200); self.assertIn(b'ACL-006',r.data)
        self.assertEqual(c.post('/red/simular',data=dict(origen=3,destino=8,servicio='HTTPS',csrf_token=token)).status_code,403)
        self.assertEqual(c.post('/red/simular',data=dict(origen=3,destino=7,servicio='HTTPS')).status_code,400)
        self.assertEqual(c.get('/red/acl').status_code,403)
