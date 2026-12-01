"""Sesiones revocables en servidor, independientes del motor RBAC/ABAC/ReBAC."""
import secrets
import time
from database import transaccion_db
from mfa import huella, habilitado


def crear_sesion(usuario, segundo_factor=False):
    """Emite un identificador opaco solo después de completar los factores requeridos."""
    if habilitado(usuario['id']) and not segundo_factor:
        raise ValueError('MFA pendiente')
    token = secrets.token_urlsafe(32)
    with transaccion_db() as c:
        c.execute('DELETE FROM sesiones_auth WHERE vence<=?', (int(time.time()),))
        c.execute('INSERT INTO sesiones_auth VALUES (?,?,?,?,?)', (token, usuario['id'], int(time.time())+8*3600, huella(usuario), int(segundo_factor)))
    return token


def sesion_valida(token, usuario):
    """Comprueba expiración, contraseña vigente y cumplimiento de MFA."""
    with transaccion_db() as c:
        fila = c.execute('SELECT * FROM sesiones_auth WHERE token=? AND usuario_id=? AND vence>?', (token, usuario['id'], int(time.time()))).fetchone()
    return bool(fila and fila['huella']==huella(usuario) and (not habilitado(usuario['id']) or fila['mfa']))


def revocar(token, desafio=None):
    """El cierre de sesión invalida también la copia de la cookie anterior."""
    with transaccion_db() as c:
        c.execute('DELETE FROM sesiones_auth WHERE token=?', (token,))
        c.execute('DELETE FROM desafios_mfa WHERE token=?', (desafio,))
