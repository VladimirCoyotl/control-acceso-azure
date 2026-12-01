"""Pruebas aisladas del historial, permisos y protección de registros."""
import unittest
import sqlite3
import test_autorizacion as anterior
from auditoria import registrar_evento, obtener_eventos, exportar_eventos_csv

class Auditoria(unittest.TestCase):
    setUp=anterior.Autorizacion.setUp
    login=anterior.Autorizacion.login
    def test_historial(self):
        u=self.db.obtener_usuario_por_id(self.usuarios['estudiante'])
        registrar_evento(u,'administracion','Prueba',recurso='Material')
        self.evaluar(self.crear(u['id'],self.material,'consultar'))
        eventos=obtener_eventos({'usuario':'estudiante'})
        self.assertEqual(len(eventos),2)
        self.assertTrue(all(e['rol']=='Estudiante' for e in eventos))
        self.assertIn('Material',exportar_eventos_csv(eventos))
    def test_proteccion(self):
        registrar_evento(None,'administracion','Prueba')
        with self.assertRaises(sqlite3.IntegrityError):
            with self.db.transaccion_db() as c: c.execute('DELETE FROM eventos_auditoria')
    def test_denegacion_web(self):
        c=self.app.test_client(); self.login(c)
        self.assertEqual(c.get('/auditoria').status_code,403)
        self.assertTrue(obtener_eventos({'resultado':'DENEGADO'}))
    def test_panel(self):
        self.db.agregar_usuario('Admin','admin@example.test','Administrador','Activo','Lab',self.password,'07:00','20:00')
        import re
        c=self.app.test_client(); token=re.search(rb'name="csrf_token"\s+value="([^"]+)"',c.get('/login').data).group(1).decode()
        self.assertEqual(c.post('/login',data=dict(correo='admin@example.test',contrasena=self.password,csrf_token=token)).status_code,302)
        for ruta in ['/auditoria','/auditoria/eventos','/auditoria/exportar','/auditoria/eventos/general/1']:
            self.assertEqual(c.get(ruta).status_code,200,ruta)
