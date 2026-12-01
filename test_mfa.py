"""Pruebas de integración con base temporal y reloj TOTP controlado."""
import unittest
import re
from unittest.mock import patch
from cryptography.fernet import Fernet
import test_autorizacion as anterior

class MFA(unittest.TestCase):
    setUp = anterior.Autorizacion.setUp

    def test_flujo_completo(self):
        import mfa
        c = self.app.test_client()
        def post(path, **datos):
            token = re.search(rb'name="csrf_token"\s+value="([^"]+)"', c.get(path).data).group(1).decode()
            return c.post(path, data=dict(datos, csrf_token=token))
        with patch.dict('os.environ', {'MFA_ENCRYPTION_KEY': Fernet.generate_key().decode()}), patch('mfa.time.time', return_value=1800000000):
            self.assertEqual(post('/login', correo='estudiante@example.test', contrasena=self.password).status_code,302)
            r=post('/mfa/configurar', accion='iniciar', contrasena=self.password)
            secreto=re.search(rb'<code>([A-Z2-7]+)</code>',r.data).group(1).decode()
            codigo=mfa.codigo_totp(secreto,60000000)
            self.assertEqual(post('/mfa/configurar',accion='confirmar',codigo=codigo).status_code,302)
            self.assertTrue(mfa.habilitado(self.usuarios['estudiante']))
            self.assertEqual(post('/login',correo='estudiante@example.test',contrasena=self.password).status_code,302)
            self.assertEqual(c.get('/').status_code,302)
            self.assertEqual(c.get(f'/recursos/{self.material}/consultar').status_code,302)
            self.assertEqual(post('/mfa/verificar',codigo=codigo).status_code,401)
            with patch('mfa.time.time',return_value=1800000030):
                self.assertEqual(post('/mfa/verificar',codigo=mfa.codigo_totp(secreto,60000001)).status_code,302)
                self.assertEqual(c.get('/').status_code,200)
                self.assertEqual(c.get('/usuarios').status_code,403)
                token=re.search(rb'name="csrf_token"\s+value="([^"]+)"',c.get('/').data).group(1).decode()
                self.assertEqual(c.post('/logout',data={'csrf_token':token}).status_code,302)
                self.assertEqual(c.get('/').status_code,302)

    def test_vector_rfc(self):
        import mfa, base64
        secreto=base64.b32encode(b'12345678901234567890').decode()
        self.assertEqual(mfa.codigo_totp(secreto,1),'287082')
        self.assertIsNone(mfa.intervalo_valido(secreto,'287082',90))

    def test_limite(self):
        import mfa
        for _ in range(5): self.assertTrue(mfa.limitar('prueba'))
        self.assertFalse(mfa.limitar('prueba'))
