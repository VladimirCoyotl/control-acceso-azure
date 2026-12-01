import os
import re
import json
import tempfile
import unittest
from pathlib import Path
from secrets import token_urlsafe
from unittest.mock import patch


class Autorizacion(unittest.TestCase):
    def setUp(self):
        """Ejecuta la operación setUp dentro de este módulo."""
        temporal = tempfile.TemporaryDirectory()
        self.addCleanup(temporal.cleanup)
        entorno = patch.dict(os.environ, {
            'CONTROL_ACCESO_DB': str(Path(temporal.name) / 'test.db'),
            'FLASK_SECRET_KEY': token_urlsafe(32)
        })
        entorno.start()
        self.addCleanup(entorno.stop)

        import database as db
        from app import app
        from motor_autorizacion import crear_solicitud, evaluar_solicitud
        from permisos import PERMISOS_POR_ROL
        from reglas_autorizacion import REGLAS_AUTORIZACION

        self.db = db
        self.app = app
        config = patch.dict(app.config, {'TESTING': True, 'SECRET_KEY': os.environ['FLASK_SECRET_KEY']})
        config.start()
        self.addCleanup(config.stop)
        self.crear = crear_solicitud
        self.evaluar = evaluar_solicitud
        self.permisos = PERMISOS_POR_ROL
        self.reglas = REGLAS_AUTORIZACION
        db.crear_tablas()
        db.agregar_columna_password_hash()
        db.agregar_atributos_abac()
        from mfa import inicializar_mfa
        inicializar_mfa()
        from dispositivos_iot import inicializar_iot
        from red import inicializar_red
        from auditoria import inicializar_auditoria
        inicializar_iot(); inicializar_red(); inicializar_auditoria()
        self.password = token_urlsafe(20)
        self.usuarios = {}
        for nombre, rol, estado, depto in [
            ('estudiante', 'Estudiante', 'Activo', 'Academico'),
            ('profesor', 'Profesor', 'Activo', 'Academico'),
            ('otro_profesor', 'Profesor', 'Activo', 'Otro'),
            ('inactivo', 'Estudiante', 'Inactivo', 'Academico')
        ]:
            correo = nombre + '@example.test'
            db.agregar_usuario(nombre, correo, rol, estado, depto, self.password if nombre == 'estudiante' else None)
            self.usuarios[nombre] = db.obtener_usuario_por_correo(correo)['id']
        self.material = db.agregar_recurso('Material academico', 'Material ficticio', 'Academico')
        # Datos compatibles con las politicas ABAC y ReBAC vigentes.
        for uid in self.usuarios.values():
            db.actualizar_horario_usuario(uid, '07:00', '20:00')
        db.actualizar_clasificacion_recurso(self.material, 'Interno')
        db.agregar_relacion(self.usuarios['profesor'], self.material)
        # Reloj fijo para que las pruebas web y del motor sean reproducibles.
        from datetime import datetime, timezone
        reloj = patch('motor_autorizacion.datetime', wraps=datetime)
        reloj.start().now.return_value = datetime(2026, 11, 28, 21, tzinfo=timezone.utc)
        self.addCleanup(reloj.stop)
        self.inactivo = db.agregar_recurso('Recurso inactivo', 'Recurso ficticio', 'Academico', 'Inactivo')

    def comprobar(self, usuario, recurso, operacion, permitido, regla, motivo=None):
        """Ejecuta la operación comprobar dentro de este módulo."""
        decision = self.evaluar(self.crear(usuario, recurso, operacion))
        self.assertEqual(decision['permitido'], permitido)
        self.assertEqual(decision['decision'], 'PERMITIDO' if permitido else 'DENEGADO')
        self.assertEqual(decision['regla'], regla)
        self.assertTrue(decision['motivo'])
        if motivo:
            self.assertIn(motivo, decision['motivo'])
        return decision

    def registros(self):
        """Ejecuta la operación registros dentro de este módulo."""
        c = self.db.conectar_db()
        try:
            return [dict(r) for r in c.execute('SELECT * FROM decisiones_autorizacion ORDER BY id')]
        finally:
            c.close()

    def login(self, cliente):
        """Ejecuta la operación login dentro de este módulo."""
        pagina = cliente.get('/login')
        token = re.search(rb'name="csrf_token"\s+value="([^"]+)"', pagina.data)
        self.assertIsNotNone(token)
        respuesta = cliente.post('/login', data={
            'correo': 'estudiante@example.test', 'contrasena': self.password,
            'csrf_token': token.group(1).decode()
        })
        self.assertEqual(respuesta.status_code, 302)
        with cliente.session_transaction() as sesion:
            self.assertEqual(sesion.get('usuario_id'), self.usuarios['estudiante'])

    def test_18_rebac_revocacion(self):
        """Comprueba el caso de prueba: 18 rebac revocacion"""
        uid = self.usuarios['profesor']
        self.assertTrue(self.db.eliminar_relacion(uid, self.material))
        self.comprobar(uid, self.material, 'editar', False, 'POL-009', 'Relacion incumplida')
        self.db.agregar_relacion(uid, self.material)
        self.comprobar(uid, self.material, 'editar', True, 'POL-009')

    def test_19_horario_global(self):
        """Comprueba el caso de prueba: 19 horario global"""
        uid = self.usuarios['profesor']
        self.db.actualizar_horario_usuario(uid, '07:00', '14:00')
        self.comprobar(uid, self.material, 'editar', False, 'POL-009', 'horario_autorizado')

    def test_20_dispositivo_restringido(self):
        """Comprueba el caso de prueba: 20 dispositivo restringido"""
        self.db.actualizar_clasificacion_recurso(self.material, 'Restringido')
        uid = self.usuarios['estudiante']
        for confianza, esperado in [(False, False), (True, True), (None, False)]:
            solicitud = self.crear(uid, self.material, 'consultar', {'dispositivo_confiable': confianza})
            self.assertEqual(self.evaluar(solicitud)['permitido'], esperado)

    def test_21_departamento_estudiante(self):
        """Comprueba el caso de prueba: 21 departamento estudiante"""
        uid = self.usuarios['estudiante']
        with self.db.transaccion_db() as conexion:
            conexion.execute('UPDATE usuarios SET departamento = ? WHERE id = ?', ('Otro', uid))
        self.comprobar(uid, self.material, 'consultar', False, 'POL-008', 'departamento_estudiante')

    def test_01_identidad_inexistente(self):
        """Comprueba el caso de prueba: 01 identidad inexistente"""
        self.comprobar(99999, self.material, 'consultar', False, 'AUT-001')

    def test_02_usuario_deshabilitado(self):
        """Comprueba el caso de prueba: 02 usuario deshabilitado"""
        self.comprobar(self.usuarios['inactivo'], self.material, 'consultar', False, 'AUT-002')

    def test_03_recurso_inexistente(self):
        """Comprueba el caso de prueba: 03 recurso inexistente"""
        self.comprobar(self.usuarios['estudiante'], 99999, 'consultar', False, 'AUT-003')

    def test_04_recurso_inactivo(self):
        """Comprueba el caso de prueba: 04 recurso inactivo"""
        self.comprobar(self.usuarios['estudiante'], self.inactivo, 'consultar', False, 'AUT-004')

    def test_05_operacion_sin_politica(self):
        """Comprueba el caso de prueba: 05 operacion sin politica"""
        self.comprobar(self.usuarios['estudiante'], self.material, 'eliminar', False, 'AUT-000')

    def test_06_rol_autorizado(self):
        """Comprueba el caso de prueba: 06 rol autorizado"""
        self.comprobar(self.usuarios['estudiante'], self.material, 'consultar', True, 'POL-008')

    def test_07_rol_no_autorizado(self):
        """Comprueba el caso de prueba: 07 rol no autorizado"""
        self.comprobar(self.usuarios['estudiante'], self.material, 'editar', False, 'POL-009', 'rol')

    def test_08_permiso_ausente(self):
        """Comprueba el caso de prueba: 08 permiso ausente"""
        self.assertIn('consultar_material', self.permisos['Estudiante'])
        permisos = [p for p in self.permisos['Estudiante'] if p != 'consultar_material']
        with patch.dict(self.permisos, {'Estudiante': permisos}):
            self.comprobar(self.usuarios['estudiante'], self.material, 'consultar', False, 'POL-008', 'consultar_material')

    def test_09_condicion_cumplida(self):
        """Comprueba el caso de prueba: 09 condicion cumplida"""
        self.comprobar(self.usuarios['profesor'], self.material, 'editar', True, 'POL-009')

    def test_10_condicion_incumplida(self):
        """Comprueba el caso de prueba: 10 condicion incumplida"""
        self.comprobar(self.usuarios['otro_profesor'], self.material, 'editar', False, 'POL-009', 'Condicion incumplida: mismo_departamento')

    def test_11_condicion_desconocida(self):
        """Comprueba el caso de prueba: 11 condicion desconocida"""
        clave = ('Material academico', 'editar')
        regla = dict(self.reglas[clave], condiciones=['condicion_inventada'])
        with patch.dict(self.reglas, {clave: regla}):
            self.comprobar(self.usuarios['profesor'], self.material, 'editar', False, 'POL-009', 'Condicion desconocida: condicion_inventada')

    def test_12_registro_permitido(self):
        """Comprueba el caso de prueba: 12 registro permitido"""
        solicitud = self.crear(self.usuarios['estudiante'], self.material, 'consultar', {'origen': 'prueba'})
        decision = self.evaluar(solicitud)
        self.assertTrue(decision['permitido'])
        registros = self.registros()
        self.assertEqual(len(registros), 1)
        r = registros[0]
        for campo in ('usuario_id', 'recurso_id', 'operacion'):
            self.assertEqual(r[campo], solicitud[campo])
        for campo in ('decision', 'regla', 'motivo'):
            self.assertEqual(r[campo], decision[campo])
        self.assertEqual(json.loads(r['contexto']), solicitud['contexto'])
        self.assertEqual(r['fecha_solicitud'], solicitud['fecha_hora'])
        self.assertEqual(r['fecha_decision'], decision['fecha_hora'])

    def test_13_registro_denegado(self):
        """Comprueba el caso de prueba: 13 registro denegado"""
        self.comprobar(99999, self.material, 'consultar', False, 'AUT-001')
        registros = self.registros()
        self.assertEqual(len(registros), 1)
        self.assertEqual(registros[0]['usuario_id'], 99999)
        self.assertEqual(registros[0]['decision'], 'DENEGADO')
        self.assertEqual(registros[0]['regla'], 'AUT-001')

    def test_14_acceso_web_autorizado(self):
        """Comprueba el caso de prueba: 14 acceso web autorizado"""
        c = self.app.test_client()
        self.login(c)
        r = c.get(f'/recursos/{self.material}/consultar')
        self.assertEqual(r.status_code, 200)
        self.assertIn(b'PERMITIDO', r.data)

    def test_15_url_sin_autorizacion(self):
        """Comprueba el caso de prueba: 15 url sin autorizacion"""
        c = self.app.test_client()
        self.login(c)
        self.assertEqual(c.get(f'/recursos/{self.material}/editar').status_code, 403)

    def test_16_acceso_sin_sesion(self):
        """Comprueba el caso de prueba: 16 acceso sin sesion"""
        c = self.app.test_client()
        r = c.get(f'/recursos/{self.material}/consultar')
        self.assertEqual(r.status_code, 302)
        self.assertTrue(r.headers['Location'].endswith('/login'))
        registros = self.registros()
        self.assertEqual(len(registros), 1)
        self.assertIsNone(registros[0]['usuario_id'])
        self.assertEqual(registros[0]['regla'], 'AUT-001')
        self.assertEqual(registros[0]['decision'], 'DENEGADO')

    def test_17_registro_web(self):
        """Comprueba el caso de prueba: 17 registro web"""
        c = self.app.test_client()
        self.login(c)
        for operacion, estado in [('consultar', 200), ('editar', 403)]:
            self.assertEqual(c.get(f'/recursos/{self.material}/{operacion}').status_code, estado)
        registros = self.registros()
        self.assertEqual(len(registros), 2)
        for r, decision, regla in zip(registros, ['PERMITIDO', 'DENEGADO'], ['POL-008', 'POL-009']):
            self.assertEqual(r['usuario_id'], self.usuarios['estudiante'])
            self.assertEqual(r['recurso_id'], self.material)
            self.assertEqual(r['decision'], decision)
            self.assertEqual(r['regla'], regla)
            self.assertEqual(json.loads(r['contexto']), {'origen': 'web', 'metodo': 'GET', 'dispositivo_confiable': False})


if __name__ == '__main__':
    unittest.main()
