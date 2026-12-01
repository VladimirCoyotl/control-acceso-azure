import os, tempfile, unittest, re
from pathlib import Path
from secrets import token_urlsafe
from unittest.mock import patch


# Suite de pruebas unitarias y de integración para autenticación, autorización, CSRF y gestión de usuarios
class Identidades(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Crea un directorio temporal aislado para no contaminar la BD real ni dejar residuos
        """Ejecuta la operación setUpClass dentro de este módulo."""
        cls.tmp = tempfile.TemporaryDirectory()
        entorno = patch.dict(os.environ, {'CONTROL_ACCESO_DB': str(Path(cls.tmp.name) / 'test.db'), 'FLASK_SECRET_KEY': token_urlsafe(32)})
        entorno.start()
        cls.addClassCleanup(entorno.stop)

        # Importa `app` y `agregar_usuario` después de definir las variables de entorno para que usen la BD temporal
        from app import app
        from database import agregar_usuario, crear_tablas, agregar_columna_password_hash, agregar_atributos_abac
        crear_tablas()
        agregar_columna_password_hash()
        agregar_atributos_abac()
        from mfa import inicializar_mfa
        inicializar_mfa()
        from dispositivos_iot import inicializar_iot
        from red import inicializar_red
        from auditoria import inicializar_auditoria
        inicializar_iot(); inicializar_red(); inicializar_auditoria()

        cls.app = app
        config = patch.dict(app.config, {'TESTING': True, 'SECRET_KEY': os.environ['FLASK_SECRET_KEY']})
        config.start()
        cls.addClassCleanup(config.stop)
        cls.password = token_urlsafe(20)
        from datetime import datetime, timezone
        reloj = patch('motor_autorizacion.datetime', wraps=datetime)
        reloj.start().now.return_value = datetime(2026, 11, 28, 21, tzinfo=timezone.utc)
        cls.addClassCleanup(reloj.stop)

        # Registra usuarios base activos para probar distintos niveles de acceso
        for rol in ('Administrador', 'Estudiante', 'Auditor'):
            agregar_usuario(rol, rol + '@example.test', rol, 'Activo', 'Lab', cls.password, horario_inicio="07:00", horario_fin="20:00")

    @classmethod
    def tearDownClass(cls):
        # Elimina el directorio temporal y su base de datos de prueba al finalizar toda la suite
        """Ejecuta la operación tearDownClass dentro de este módulo."""
        cls.tmp.cleanup()

    def token(self, c, path='/login'):
        # Solicita una vista HTML y extrae el `csrf_token` renderizado para enviarlo en peticiones POST
        """Ejecuta la operación token dentro de este módulo."""
        return re.search(rb'name="csrf_token"\s+value="([^"]+)"', c.get(path).data).group(1).decode()

    def login(self, c, rol, password=None):
        # Envía credenciales al endpoint /login usando el correo derivado de `rol` (`<rol>@example.test`)
        """Ejecuta la operación login dentro de este módulo."""
        return c.post('/login', data=dict(
            correo=rol + '@example.test',
            contrasena=password or self.password,
            csrf_token=self.token(c)
        ))

    def test_01_anonimo(self):
        # Un visitante sin sesión debe ser redirigido (302) al login al intentar acceder a /usuarios
        """Comprueba el caso de prueba: 01 anonimo"""
        self.assertEqual(self.app.test_client().get('/usuarios').status_code, 302)

    def test_02_login_logout(self):
        # Verifica inicio de sesión válido, acceso a ruta protegida, cierre de sesión y bloqueo posterior
        """Comprueba el caso de prueba: 02 login logout"""
        c = self.app.test_client()
        self.assertEqual(self.login(c, 'Administrador').status_code, 302)
        self.assertEqual(c.get('/usuarios').status_code, 200)
        self.assertEqual(c.post('/logout', data={'csrf_token': self.token(c, '/usuarios')}).status_code, 302)
        self.assertEqual(c.get('/usuarios').status_code, 302)

    def test_03_incorrecta(self):
        # Una contraseña incorrecta debe devolver 401 (No autorizado)
        """Comprueba el caso de prueba: 03 incorrecta"""
        self.assertEqual(self.login(self.app.test_client(), 'Administrador', 'incorrecta').status_code, 401)

    def test_04_estudiante(self):
        # Verifica que Estudiante no pueda listar usuarios (403) ni editar (403), pero sí ver permisos (200)
        """Comprueba el caso de prueba: 04 estudiante"""
        c = self.app.test_client()
        self.login(c, 'Estudiante')
        self.assertEqual(c.get('/usuarios').status_code, 403)
        self.assertEqual(c.post('/usuarios/editar/1', data={'csrf_token': self.token(c, '/permisos')}).status_code, 403)
        self.assertEqual(c.get('/permisos').status_code, 200)

    def test_05_auditor(self):
        # Verifica que Auditor tenga acceso de lectura a /usuarios (200) pero no pueda crear ni editar (403)
        """Comprueba el caso de prueba: 05 auditor"""
        c = self.app.test_client()
        self.login(c, 'Auditor')
        self.assertEqual(c.get('/usuarios').status_code, 200)
        self.assertEqual(c.get('/usuarios/nuevo').status_code, 403)
        self.assertEqual(c.get('/usuarios/editar/1').status_code, 403)

    def test_06_csrf(self):
        # Una petición POST sin token CSRF válido debe ser rechazada con 400 por Flask-WTF
        """Comprueba el caso de prueba: 06 csrf"""
        c = self.app.test_client()
        self.login(c, 'Administrador')
        self.assertEqual(c.post('/usuarios/nuevo').status_code, 400)

    def test_07_crud(self):
        # Prueba el flujo completo: alta, hash de contraseña, correo duplicado (409), edición,
        # invalidación de sesión al desactivar cuenta, reactivación y validación de rol inválido (400)
        """Comprueba el caso de prueba: 07 crud"""
        from database import obtener_usuario_por_correo, verificar_contrasena

        c = self.app.test_client()
        self.login(c, 'Administrador')

        d = dict(
            nombre='Prueba',
            correo='nuevo@example.test',
            rol='Profesor',
            estado='Activo',
            departamento='Lab', horario_inicio='07:00', horario_fin='20:00',
            contrasena=self.password,
            csrf_token=self.token(c, '/usuarios/nuevo')
        )

        # Crea el nuevo usuario y verifica que su contraseña se guarde hasheada y verificable
        self.assertEqual(c.post('/usuarios/nuevo', data=d).status_code, 302)
        u = obtener_usuario_por_correo(d['correo'])
        self.assertNotEqual(u['password_hash'], self.password)
        self.assertTrue(verificar_contrasena(u['password_hash'], self.password))

        # Intentar registrar el mismo correo debe devolver 409 (Conflict)
        self.assertEqual(c.post('/usuarios/nuevo', data=d).status_code, 409)

        # Inicia sesión con el usuario recién creado (`nuevo@example.test` mediante `self.login(..., 'nuevo')`)
        other = self.app.test_client()
        self.assertEqual(self.login(other, 'nuevo').status_code, 302)

        # Desactiva la cuenta y cambia el rol sin modificar la contraseña (debe conservar el hash anterior)
        d.update(estado='Inactivo', rol='Técnico', contrasena='', csrf_token=self.token(c, '/usuarios'))
        self.assertEqual(c.post('/usuarios/editar/' + str(u['id']), data=d).status_code, 302)

        # Al estar inactivo, su sesión activa deja de ser válida (redirige a login) y no puede volver a iniciar sesión (401)
        self.assertEqual(other.get('/permisos').status_code, 302)
        self.assertEqual(self.login(other, 'nuevo').status_code, 401)

        # Reactiva la cuenta y verifica que pueda iniciar sesión nuevamente
        d['estado'] = 'Activo'
        self.assertEqual(c.post('/usuarios/editar/' + str(u['id']), data=d).status_code, 302)
        self.assertEqual(self.login(other, 'nuevo').status_code, 302)

        # Enviar un rol inexistente debe fallar con 400 (Bad Request)
        d['rol'] = 'inventado'
        self.assertEqual(c.post('/usuarios/nuevo', data=d).status_code, 400)

    def test_08_temporal(self):
        # Verifica que una ruta temporal o inexistente (`/verificar-sesion`) devuelva 404
        """Comprueba el caso de prueba: 08 temporal"""
        self.assertEqual(self.app.test_client().get('/verificar-sesion').status_code, 404)


if __name__ == '__main__':
    # Ejecuta la suite de pruebas cuando se corre el archivo directamente
    unittest.main()