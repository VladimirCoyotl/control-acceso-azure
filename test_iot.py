"""Pruebas IoT aisladas, sin equipos físicos ni datos originales."""
import unittest
import test_autorizacion as anterior

class IoT(unittest.TestCase):
    setUp = anterior.Autorizacion.setUp
    def preparar(self):
        from dispositivos_iot import inicializar_iot, obtener_dispositivos
        from politicas_iot import evaluar_solicitud_iot
        inicializar_iot()
        self.eval = evaluar_solicitud_iot
        self.ds = obtener_dispositivos()
        self.db.agregar_usuario('Admin','iot-admin@example.test','Administrador','Activo','Academico',self.password,'07:00','20:00')
        self.admin = self.db.obtener_usuario_por_correo('iot-admin@example.test')['id']
    def config(self, did, estado='Habilitado', permisos=None):
        return self.eval(self.admin,did,'configurar',cambios=dict(estado=estado,nivel_acceso='Interno',confiable=1,permisos=permisos or [],responsables=[]))
    def test_profesor_abre(self):
        self.preparar(); self.assertTrue(self.eval(self.usuarios['profesor'],self.ds[0]['id'],'abrir')['permitido'])
        from dispositivos_iot import obtener_dispositivos
        self.assertEqual(obtener_dispositivos()[0]['estado_operativo'],'Abierta')
    def test_estudiante_denegado_y_registrado(self):
        self.preparar(); did=self.ds[1]['id']; self.assertFalse(self.eval(self.usuarios['estudiante'],did,'activar')['permitido'])
        with self.db.transaccion_db() as c:
            self.assertEqual(c.execute('SELECT resultado FROM eventos_iot').fetchone()[0],'DENEGADO')
            self.assertEqual(c.execute('SELECT estado_operativo FROM dispositivos_iot WHERE id=?',(did,)).fetchone()[0],'En espera')
    def test_deshabilitado(self):
        self.preparar(); did=self.ds[1]['id']; self.assertTrue(self.config(did,'Deshabilitado',['reportar'])['permitido'])
        self.assertEqual(self.eval(self.admin,did,'reportar','dispositivo')['regla'],'IOT-ABAC-001')
    def test_modificar_permisos(self):
        self.preparar(); did=self.ds[0]['id']; self.assertTrue(self.config(did,permisos=['cerrar'])['permitido'])
        self.assertEqual(self.eval(self.usuarios['profesor'],did,'abrir')['regla'],'IOT-PERM')
    def test_dispositivo_reporta(self):
        self.preparar(); did=self.ds[1]['id']; self.assertTrue(self.eval(self.admin,did,'reportar','dispositivo')['permitido']); self.assertFalse(self.eval(self.admin,did,'administrar','dispositivo')['permitido'])
    def test_sin_identidad(self):
        self.preparar(); self.assertFalse(self.eval(None,self.ds[0]['id'],'abrir')['permitido'])
    def test_web(self):
        self.preparar(); c=self.app.test_client()
        import re
        token=lambda ruta: re.search(rb'name="csrf_token"\s+value="([^"]+)"',c.get(ruta).data).group(1).decode()
        self.assertEqual(c.post('/login',data={'correo':'iot-admin@example.test','contrasena':self.password,'csrf_token':token('/login')}).status_code,302)
        self.assertEqual(c.get('/dispositivos').status_code,200)
        self.assertEqual(c.post('/dispositivos/1/operar',data={'operacion':'abrir','csrf_token':token('/dispositivos')}).status_code,200)
        self.assertEqual(c.post('/dispositivos/1/operar',data={'operacion':'cerrar'}).status_code,400)
    def test_cerradura_reporta(self):
        self.preparar(); did=self.ds[0]['id']
        self.assertTrue(self.eval(self.admin,did,'reportar','dispositivo')['permitido'])
        self.assertTrue(self.config(did,permisos=['cerrar'])['permitido'])
        from dispositivos_iot import inicializar_iot
        inicializar_iot()
        self.assertEqual(self.eval(self.admin,did,'reportar','dispositivo')['regla'],'IOT-PERM')
