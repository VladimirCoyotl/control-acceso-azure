"""Pruebas de 7.5.6 sobre una base temporal, sin alterar datos reales."""
import unittest
import test_autorizacion as anterior

# Reutiliza únicamente la preparación de la suite anterior.
class IntegracionWeb(unittest.TestCase):
    setUp = anterior.Autorizacion.setUp
    login = anterior.Autorizacion.login
    registros = anterior.Autorizacion.registros

    def token(self, c, ruta):
        """Ejecuta la operación token dentro de este módulo."""
        import re
        return re.search(rb'name="csrf_token"\s+value="([^"]+)"', c.get(ruta).data).group(1).decode()

    def admin(self):
        """Ejecuta la operación admin dentro de este módulo."""
        self.db.agregar_usuario('Admin', 'admin@example.test', 'Administrador', 'Activo', 'Academico', self.password, '07:00', '20:00')
        c = self.app.test_client()
        self.assertEqual(c.post('/login', data={'correo':'admin@example.test','contrasena':self.password,'csrf_token':self.token(c,'/login')}).status_code,302)
        return c

    def test_horario_sesion(self):
        """Comprueba el caso de prueba: horario sesion"""
        c = self.admin()
        uid = self.db.obtener_usuario_por_correo('admin@example.test')['id']
        self.db.actualizar_horario_usuario(uid,'07:00','14:00')
        self.assertEqual(c.get('/usuarios').status_code,403)
        self.assertEqual(c.get('/politicas').status_code,403)

    def test_horario_login(self):
        """Comprueba el caso de prueba: horario login"""
        self.db.actualizar_horario_usuario(self.usuarios['estudiante'],'07:00','14:00')
        c = self.app.test_client()
        self.assertEqual(c.post('/login',data={'correo':'estudiante@example.test','contrasena':self.password,'csrf_token':self.token(c,'/login')}).status_code,403)

    def test_clasificacion(self):
        """Comprueba el caso de prueba: clasificacion"""
        c = self.admin()
        ruta = f'/recursos/{self.material}/clasificacion'
        self.assertEqual(c.post(ruta,data={'clasificacion':'Restringido','csrf_token':self.token(c,'/recursos')}).status_code,302)
        self.assertEqual(self.db.obtener_recurso_por_id(self.material)['clasificacion'],'Restringido')

    def test_relacion(self):
        """Comprueba el caso de prueba: relacion"""
        c = self.admin()
        datos = {'usuario_id':self.usuarios['profesor'],'recurso_id':self.material,'accion':'eliminar','csrf_token':self.token(c,'/relaciones')}
        self.assertEqual(c.post('/relaciones',data=datos).status_code,302)
        self.assertFalse(self.db.existe_relacion(self.usuarios['profesor'],self.material))
        datos['accion']='agregar'
        self.assertEqual(c.post('/relaciones',data=datos).status_code,302)
        self.assertTrue(self.db.existe_relacion(self.usuarios['profesor'],self.material))

    def test_simulacion_aislada(self):
        """Comprueba el caso de prueba: simulacion aislada"""
        c = self.app.test_client(); self.login(c)
        self.db.actualizar_clasificacion_recurso(self.material,'Restringido')
        self.assertIn(b'PERMITIDO',c.post('/solicitudes',data={'recurso_id':self.material,'operacion':'consultar','confianza':'si','csrf_token':self.token(c,'/solicitudes')}).data)
        self.assertEqual(c.get(f'/recursos/{self.material}/consultar?dispositivo_confiable=true').status_code,403)
        self.assertEqual(c.get('/relaciones').status_code,403)
        self.assertEqual(c.get('/politicas').status_code,200)
