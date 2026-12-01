"""Segundo factor TOTP (RFC 6238), con secretos cifrados y consumo atómico."""
import base64
import hashlib
import hmac
import secrets
import struct
import time
from cryptography.fernet import Fernet
import os
from database import transaccion_db


def cifrador():
    """La clave persistente se configura fuera del repositorio."""
    return Fernet(os.environ['MFA_ENCRYPTION_KEY'].encode())


def generar_secreto():
    """Genera 160 bits aleatorios, compatibles con aplicaciones autenticadoras."""
    return base64.b32encode(secrets.token_bytes(20)).decode()


def codigo_totp(secreto, intervalo):
    """Calcula seis dígitos mediante HMAC-SHA1 y truncamiento RFC 4226."""
    digest = hmac.new(base64.b32decode(secreto), struct.pack('>Q', intervalo), hashlib.sha1).digest()
    offset = digest[-1] & 15
    return f'{(struct.unpack(">I", digest[offset:offset+4])[0] & 0x7fffffff) % 1000000:06d}'


def intervalo_valido(secreto, codigo, ahora=None):
    """Acepta solo el intervalo actual de 30 segundos, sin tolerancia adicional."""
    if len(codigo) != 6 or not codigo.isascii() or not codigo.isdigit():
        return None
    intervalo = int(time.time() if ahora is None else ahora) // 30
    return intervalo if hmac.compare_digest(codigo_totp(secreto, intervalo), codigo) else None


def inicializar_mfa():
    """Migración aditiva: no modifica las identidades ni los registros anteriores."""
    with transaccion_db() as c:
        c.execute('''CREATE TABLE IF NOT EXISTS mfa_usuarios (
            usuario_id INTEGER PRIMARY KEY REFERENCES usuarios(id), secreto TEXT NOT NULL,
            ultimo_intervalo INTEGER NOT NULL DEFAULT -1)''')
        c.execute('''CREATE TABLE IF NOT EXISTS desafios_mfa (
            token TEXT PRIMARY KEY, usuario_id INTEGER NOT NULL REFERENCES usuarios(id),
            tipo TEXT NOT NULL, secreto TEXT, vence INTEGER NOT NULL, intentos INTEGER NOT NULL DEFAULT 0,
            huella TEXT NOT NULL)''')
        c.execute('''CREATE TABLE IF NOT EXISTS sesiones_auth (
            token TEXT PRIMARY KEY, usuario_id INTEGER NOT NULL REFERENCES usuarios(id),
            vence INTEGER NOT NULL, huella TEXT NOT NULL, mfa INTEGER NOT NULL)''')
        c.execute('''CREATE TABLE IF NOT EXISTS limites_auth (
            clave TEXT PRIMARY KEY, inicio INTEGER NOT NULL, intentos INTEGER NOT NULL)''')


def huella(usuario):
    """Vincula desafíos y sesiones a la versión de las credenciales."""
    return hashlib.sha256((usuario['password_hash'] or '').encode()).hexdigest()


def habilitado(uid):
    with transaccion_db() as c:
        return c.execute('SELECT 1 FROM mfa_usuarios WHERE usuario_id=?', (uid,)).fetchone() is not None


def limitar(clave, maximo=5, ventana=300):
    """Contador persistente; no se reinicia al abrir otra ventana del navegador."""
    ahora = int(time.time())
    with transaccion_db() as c:
        c.execute('BEGIN IMMEDIATE')
        fila = c.execute('SELECT * FROM limites_auth WHERE clave=?', (clave,)).fetchone()
        if not fila or ahora >= fila['inicio'] + ventana:
            c.execute('INSERT OR REPLACE INTO limites_auth VALUES (?,?,1)', (clave, ahora))
            return True
        if fila['intentos'] >= maximo:
            return False
        c.execute('UPDATE limites_auth SET intentos=intentos+1 WHERE clave=?', (clave,))
        return True


def crear_desafio(usuario, tipo):
    """Guarda el desafío en SQLite; la cookie solo recibe un identificador aleatorio."""
    token = secrets.token_urlsafe(32)
    secreto = cifrador().encrypt(generar_secreto().encode()).decode() if tipo == 'alta' else None
    with transaccion_db() as c:
        c.execute('DELETE FROM desafios_mfa WHERE vence<=?', (int(time.time()),))
        c.execute('INSERT INTO desafios_mfa VALUES (?,?,?,?,?,0,?)', (token, usuario['id'], tipo, secreto, int(time.time())+300, huella(usuario)))
    return token


def consultar_desafio(token, tipo):
    with transaccion_db() as c:
        return c.execute('SELECT * FROM desafios_mfa WHERE token=? AND tipo=? AND vence>? AND intentos<5', (token, tipo, int(time.time()))).fetchone()


def consumir_desafio(token, usuario, tipo, codigo):
    """Verifica y consume el intervalo en una transacción, incluso ante peticiones simultáneas."""
    with transaccion_db() as c:
        c.execute('BEGIN IMMEDIATE')
        d = c.execute('SELECT * FROM desafios_mfa WHERE token=? AND tipo=?', (token,tipo)).fetchone()
        if not d or d['usuario_id'] != usuario['id'] or d['huella'] != huella(usuario) or d['vence'] <= time.time() or d['intentos'] >= 5:
            return False
        c.execute('UPDATE desafios_mfa SET intentos=intentos+1 WHERE token=?', (token,))
        fila = c.execute('SELECT * FROM mfa_usuarios WHERE usuario_id=?', (usuario['id'],)).fetchone()
        if (tipo == 'alta' and fila) or (tipo == 'login' and not fila):
            return False
        cifrado = d['secreto'] if tipo == 'alta' else fila['secreto']
        intervalo = intervalo_valido(cifrador().decrypt(cifrado.encode()).decode(), codigo)
        if intervalo is None or (fila and intervalo <= fila['ultimo_intervalo']):
            return False
        if tipo == 'alta':
            c.execute('INSERT INTO mfa_usuarios VALUES (?,?,?)', (usuario['id'], cifrado, intervalo))
            c.execute('DELETE FROM sesiones_auth WHERE usuario_id=?', (usuario['id'],))
        else:
            c.execute('UPDATE mfa_usuarios SET ultimo_intervalo=? WHERE usuario_id=?', (intervalo, usuario['id']))
        c.execute('DELETE FROM desafios_mfa WHERE token=?', (token,))
        return True
