"""Inicialización local de una cuenta administrativa ficticia."""
from getpass import getpass
# Importa las funciones de inicialización y registro de usuarios desde el módulo de base de datos
from database import crear_tablas, agregar_columna_password_hash, agregar_usuario, agregar_atributos_abac
import sqlite3

# Ejecuta el script únicamente cuando se invoca de forma directa (no al importarlo como módulo)
if __name__ == '__main__':
    # Asegura que existan las tablas necesarias y la columna para almacenar el hash de contraseña
    crear_tablas()
    agregar_columna_password_hash()
    agregar_atributos_abac()

    # Solicita por consola un correo de prueba y elimina espacios en blanco alrededor
    correo = input('Correo ficticio del administrador: ').strip()

    # Verifica una estructura básica de correo: un solo '@', partes antes/después no vacías y sin espacios
    if correo.count('@') != 1 or not all(correo.split('@')) or any(c.isspace() for c in correo):
        raise SystemExit('Correo inválido.')

    # Solicita la contraseña sin mostrar los caracteres en pantalla
    password = getpass('Contraseña de prueba (mínimo 12 caracteres): ')

    # Valida la longitud permitida (12 a 256 caracteres) y exige que coincida con la confirmación
    if not 12 <= len(password) <= 256 or password != getpass('Confirma contraseña: '):
        raise SystemExit('Contraseña inválida o no coincide.')

    try:
        # Registra el usuario inicial con rol 'Administrador', estado 'Activo' y departamento 'Laboratorio'
        agregar_usuario('Administrador de prueba', correo, 'Administrador', 'Activo', 'Laboratorio', contrasena=password, horario_inicio="00:00", horario_fin="23:59")
    except sqlite3.IntegrityError:
        # Captura el error si ya existe un registro con el mismo correo (restricción UNIQUE)
        raise SystemExit('Correo ya registrado; utiliza otro correo ficticio.')

    print('Administrador creado.')