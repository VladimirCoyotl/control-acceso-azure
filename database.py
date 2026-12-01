from contextlib import contextmanager
import sqlite3
from pathlib import Path
import os
import json

from werkzeug.security import generate_password_hash, check_password_hash


# Establecer conexión con la base de datos SQLite y configurar filas tipo diccionario (sqlite3.Row)
def conectar_db():
    """Establecer conexión con la base de datos SQLite y configurar filas tipo diccionario (sqlite3.Row)"""
    conexion = sqlite3.connect(
        os.getenv(
            "CONTROL_ACCESO_DB",
            str(Path(__file__).with_name("control_acceso.db"))
        )
    )

    conexion.row_factory = sqlite3.Row

    conexion.execute("PRAGMA foreign_keys = ON")

    return conexion


@contextmanager
def transaccion_db():
    """Confirma o revierte la transacción y siempre cierra la conexión SQLite."""
    conexion = conectar_db()
    try:
        with conexion:
            yield conexion
    finally:
        # Windows requiere liberar el archivo antes de eliminar una base temporal.
        conexion.close()


# Crear las tablas necesarias si aún no existen en la base de datos

def crear_tablas():
    """Ejecuta la operación crear tablas dentro de este módulo."""
    conexion = conectar_db()

    try:
        cursor = conexion.cursor()

        # Tabla principal de usuarios
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS usuarios (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                nombre TEXT NOT NULL,
                correo TEXT NOT NULL UNIQUE,
                rol TEXT NOT NULL,
                estado TEXT NOT NULL,
                departamento TEXT NOT NULL DEFAULT 'Sin asignar',
                fecha_registro TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
        """)

        # Tabla de recursos protegidos
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS recursos (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                nombre TEXT NOT NULL UNIQUE,
                descripcion TEXT NOT NULL,
                departamento TEXT NOT NULL,
                estado TEXT NOT NULL DEFAULT 'Activo'
                    CHECK (estado IN ('Activo', 'Inactivo')),
                fecha_registro TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
        """)



        cursor.execute("""
            CREATE TABLE IF NOT EXISTS decisiones_autorizacion (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                usuario_id INTEGER,
                recurso_id INTEGER,
                operacion TEXT,
                contexto TEXT NOT NULL,
                decision TEXT NOT NULL
                    CHECK (decision IN ('PERMITIDO', 'DENEGADO')),
                regla TEXT NOT NULL,
                motivo TEXT NOT NULL,
                fecha_solicitud TEXT NOT NULL,
                fecha_decision TEXT NOT NULL
            )
        """)


                # Tabla de relaciones ReBAC
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS relaciones_usuario_recurso (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                usuario_id INTEGER NOT NULL,
                recurso_id INTEGER NOT NULL,
                tipo_relacion TEXT NOT NULL,
                fecha_registro TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,

                FOREIGN KEY (usuario_id) REFERENCES usuarios(id),
                FOREIGN KEY (recurso_id) REFERENCES recursos(id),

                UNIQUE (usuario_id, recurso_id, tipo_relacion),

                CHECK (tipo_relacion IN ('responsable'))
            )
        """)


        conexion.commit()

    finally:
        conexion.close()



# Agregar la columna para almacenar hashes de contraseñas (migración ligera para bases existentes)
def agregar_columna_password_hash():
    """Agregar la columna para almacenar hashes de contraseñas (migración ligera para bases existentes)"""
    conexion = conectar_db()

    try:
        cursor = conexion.cursor()

        # Consultar metadatos de las columnas actuales de la tabla 'usuarios'
        cursor.execute("PRAGMA table_info(usuarios)")
        columnas = cursor.fetchall()

        # Extraer únicamente los nombres de columna
        nombres_columnas = [columna["name"] for columna in columnas]

        # Agregar la columna solamente si no existe para evitar errores de columna duplicada
        if "password_hash" not in nombres_columnas:
            cursor.execute("""
                ALTER TABLE usuarios
                ADD COLUMN password_hash TEXT
            """)

            conexion.commit()
            print("Columna password_hash agregada correctamente")
        else:
            print("La columna password_hash ya existe")

    finally:
        conexion.close()


# Migracion idempotente: agrega atributos sin borrar registros existentes.
def agregar_atributos_abac():
    """Migracion idempotente: agrega atributos sin borrar registros existentes."""
    conexion = conectar_db()

    try:
        cursor = conexion.cursor()

        # Consultar las columnas existentes de usuarios
        cursor.execute("PRAGMA table_info(usuarios)")

        columnas_usuarios = {
            columna["name"] for columna in cursor.fetchall()
        }

        # Agregar horario de inicio autorizado
        if "horario_inicio" not in columnas_usuarios:
            cursor.execute("""
                ALTER TABLE usuarios
                ADD COLUMN horario_inicio TEXT
            """)

        # Agregar horario de finalizacion autorizado
        if "horario_fin" not in columnas_usuarios:
            cursor.execute("""
                ALTER TABLE usuarios
                ADD COLUMN horario_fin TEXT
            """)

        # Consultar las columnas existentes de recursos
        cursor.execute("PRAGMA table_info(recursos)")

        columnas_recursos = {
            columna["name"] for columna in cursor.fetchall()
        }

        # Agregar clasificacion del recurso
        if "clasificacion" not in columnas_recursos:
            cursor.execute("""
                ALTER TABLE recursos
                ADD COLUMN clasificacion TEXT
                NOT NULL DEFAULT 'Restringido'
                CHECK (
                    clasificacion IN (
                        'Publico', 'Interno', 'Restringido'
                    )
                )
            """)

        conexion.commit()

        print("Atributos ABAC configurados correctamente")

    except Exception:
        conexion.rollback()
        raise

    finally:
        conexion.close()







# Generar un hash seguro (con salt) a partir de una contraseña en texto plano
def generar_hash_contrasena(contrasena):
    """Generar un hash seguro (con salt) a partir de una contraseña en texto plano"""
    return generate_password_hash(contrasena)


# Verificar si una contraseña en texto plano coincide con el hash almacenado
def verificar_contrasena(hash_almacenado, contrasena):
    """Verificar si una contraseña en texto plano coincide con el hash almacenado"""
    return check_password_hash(hash_almacenado, contrasena)


# Guardar o actualizar el hash de la contraseña de un usuario específico por su ID
def guardar_contrasena_usuario(id_usuario, contrasena):
    """Guardar o actualizar el hash de la contraseña de un usuario específico por su ID"""
    conexion = conectar_db()

    try:
        cursor = conexion.cursor()

        # Generar el hash antes de persistirlo (nunca guardar contraseñas en texto plano)
        hash_contrasena = generar_hash_contrasena(contrasena)

        # Actualizar únicamente el campo password_hash del usuario indicado
        cursor.execute("""
            UPDATE usuarios
            SET password_hash = ?
            WHERE id = ?
        """, (hash_contrasena, id_usuario))

        conexion.commit()

        # Devuelve True si se actualizó al menos una fila, o False si el ID no existía
        return cursor.rowcount > 0

    except Exception:
        # Revierte cualquier cambio pendiente en la transacción si ocurre un error
        conexion.rollback()
        raise

    finally:
        conexion.close()


# Buscar un usuario mediante su correo electrónico
def obtener_usuario_por_correo(correo):
    """Buscar un usuario mediante su correo electrónico"""
    conexion = conectar_db()

    try:
        cursor = conexion.cursor()

        # Consulta parametrizada con '?' para prevenir inyección SQL
        cursor.execute("""
            SELECT *
            FROM usuarios
            WHERE correo = ?
        """, (correo,))

        usuario = cursor.fetchone()

        return usuario

    finally:
        conexion.close()


# Autenticar un usuario comprobando existencia, estado activo, hash presente y contraseña válida
def autenticar_usuario(correo, contrasena):

    # Buscar el usuario por correo electrónico
    """Autenticar un usuario comprobando existencia, estado activo, hash presente y contraseña válida"""
    usuario = obtener_usuario_por_correo(correo)

    # Comprobar que el usuario existe
    if usuario is None:
        return None

    # Comprobar que la cuenta está activa
    if usuario["estado"] != "Activo":
        return None

    # Obtener el hash almacenado en la base de datos
    hash_almacenado = usuario["password_hash"]

    # Comprobar que tiene una contraseña configurada
    if hash_almacenado is None:
        return None

    # Verificar la contraseña proporcionada contra el hash almacenado
    if not verificar_contrasena(hash_almacenado, contrasena):
        return None

    # Devolver el registro del usuario autenticado
    return usuario


# Registrar un nuevo usuario en la base de datos
def agregar_usuario(nombre, correo, rol, estado, departamento, contrasena=None, horario_inicio=None, horario_fin=None):
    """Registrar un nuevo usuario en la base de datos"""
    conexion = conectar_db()

    try:
        cursor = conexion.cursor()

        # Inserta el usuario con marca de tiempo actual y hashea la contraseña si se proporciona
        cursor.execute("""
            INSERT INTO usuarios (
                nombre, correo, rol, estado,
                departamento, fecha_registro, password_hash, horario_inicio, horario_fin
            )
            VALUES (?, ?, ?, ?, ?, CURRENT_TIMESTAMP, ?, ?, ?)
        """, (nombre, correo, rol, estado, departamento, generar_hash_contrasena(contrasena) if contrasena else None, horario_inicio, horario_fin))

        conexion.commit()

    except Exception:
        conexion.rollback()
        raise

    finally:
        conexion.close()


# Consultar todos los registros de la tabla usuarios
def obtener_usuarios():
    """Consultar todos los registros de la tabla usuarios"""
    conexion = conectar_db()

    try:
        cursor = conexion.cursor()

        cursor.execute("SELECT * FROM usuarios")
        usuarios = cursor.fetchall()

        return usuarios

    finally:
        conexion.close()


# Consultar un usuario específico por su clave primaria (id)
def obtener_usuario_por_id(id_usuario):
    """Consultar un usuario específico por su clave primaria (id)"""
    conexion = conectar_db()

    try:
        cursor = conexion.cursor()

        cursor.execute(
            "SELECT * FROM usuarios WHERE id = ?",
            (id_usuario,)
        )

        usuario = cursor.fetchone()

        return usuario

    finally:
        conexion.close()


# Modificar los datos de un usuario existente; conserva su contraseña actual si `contrasena` es None/vacía
def actualizar_usuario(id_usuario, nombre, correo, rol, estado, departamento, contrasena=None, horario_inicio=None, horario_fin=None):
    """Modificar los datos de un usuario existente; conserva su contraseña actual si `contrasena` es None/vacía"""
    conexion = conectar_db()

    try:
        cursor = conexion.cursor()

        # COALESCE mantiene `password_hash` intacto cuando el parámetro recibido es NULL (None)
        cursor.execute("""
            UPDATE usuarios SET nombre = ?, correo = ?, rol = ?, estado = ?, departamento = ?, password_hash = COALESCE(?, password_hash), horario_inicio = COALESCE(?, horario_inicio), horario_fin = COALESCE(?, horario_fin)
            WHERE id = ? """, (nombre, correo, rol, estado, departamento, generar_hash_contrasena(contrasena) if contrasena else None, horario_inicio, horario_fin, id_usuario))

        conexion.commit()

    except Exception:
        conexion.rollback()
        raise

    finally:
        conexion.close()


# Eliminar físicamente un usuario de la base de datos por su ID
def eliminar_usuario(id_usuario):
    """Eliminar físicamente un usuario de la base de datos por su ID"""
    conexion = conectar_db()

    try:
        cursor = conexion.cursor()

        cursor.execute(
            "DELETE FROM usuarios WHERE id = ?",
            (id_usuario,)
        )

        conexion.commit()

    except Exception:
        conexion.rollback()
        raise

    finally:
        conexion.close()



# Registrar un nuevo recurso
def agregar_recurso(nombre, descripcion, departamento, estado="Activo"):
    """Registrar un nuevo recurso"""
    conexion = conectar_db()

    try:
        cursor = conexion.cursor()

        cursor.execute("""
            INSERT INTO recursos
            (nombre, descripcion, departamento, estado)
            VALUES (?, ?, ?, ?)
        """, (nombre, descripcion, departamento, estado))

        conexion.commit()

        return cursor.lastrowid

    finally:
        conexion.close()



# Obtener todos los recursos registrados
def obtener_recursos():
    """Obtener todos los recursos registrados"""
    conexion = conectar_db()

    try:
        cursor = conexion.cursor()

        cursor.execute("""
            SELECT * FROM recursos
            ORDER BY id
        """)

        return cursor.fetchall()

    finally:
        conexion.close()



# Obtener un recurso mediante su identificador
def obtener_recurso_por_id(recurso_id):
    """Obtener un recurso mediante su identificador"""
    conexion = conectar_db()

    try:
        cursor = conexion.cursor()

        cursor.execute("""
            SELECT * FROM recursos
            WHERE id = ?
        """, (recurso_id,))

        return cursor.fetchone()

    finally:
        conexion.close()


# Registrar una decision de autorizacion
def registrar_decision(solicitud, decision):

    """Registrar una decision de autorizacion"""
    conexion = conectar_db()

    try:
        cursor = conexion.cursor()

        cursor.execute("""
            INSERT INTO decisiones_autorizacion (
                usuario_id,
                recurso_id,
                operacion,
                contexto,
                decision,
                regla,
                motivo,
                fecha_solicitud,
                fecha_decision
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            solicitud.get("usuario_id"),
            solicitud.get("recurso_id"),
            solicitud.get("operacion"),
            json.dumps(solicitud.get("contexto", {})),
            decision["decision"],
            decision["regla"],
            decision["motivo"],
            solicitud["fecha_hora"],
            decision["fecha_hora"]
        ))

        conexion.commit()

        return cursor.lastrowid

    finally:
        conexion.close()



# Registra una relacion persistente; devuelve su ID. SQLite valida claves y duplicados.
def agregar_relacion(usuario_id, recurso_id, tipo_relacion="responsable"):
    """Registra una relacion persistente; devuelve su ID. SQLite valida claves y duplicados."""
    conexion = conectar_db()

    try:
        cursor = conexion.cursor()

        cursor.execute("""
            INSERT INTO relaciones_usuario_recurso
            (usuario_id, recurso_id, tipo_relacion)
            VALUES (?, ?, ?)
        """, (usuario_id, recurso_id, tipo_relacion))

        conexion.commit()

        return cursor.lastrowid

    finally:
        conexion.close()

# Consulta relaciones con nombres de usuarios y recursos mediante JOIN.
def obtener_relaciones():
    """Consulta relaciones con nombres de usuarios y recursos mediante JOIN."""
    conexion = conectar_db()

    try:
        cursor = conexion.cursor()

        cursor.execute("""
            SELECT
                rel.id,
                rel.usuario_id,
                u.nombre AS nombre_usuario,
                rel.recurso_id,
                r.nombre AS nombre_recurso,
                rel.tipo_relacion,
                rel.fecha_registro

            FROM relaciones_usuario_recurso AS rel

            INNER JOIN usuarios AS u
                ON rel.usuario_id = u.id

            INNER JOIN recursos AS r
                ON rel.recurso_id = r.id

            ORDER BY rel.id
        """)

        return cursor.fetchall()

    finally:
        conexion.close()





# Comprueba la existencia de una relacion; no modifica la base de datos.
def existe_relacion(usuario_id, recurso_id, tipo_relacion="responsable"):
    """Comprueba la existencia de una relacion; no modifica la base de datos."""
    conexion = conectar_db()

    try:
        cursor = conexion.cursor()

        cursor.execute("""
            SELECT 1
            FROM relaciones_usuario_recurso
            WHERE usuario_id = ?
            AND recurso_id = ?
            AND tipo_relacion = ?
        """, (usuario_id, recurso_id, tipo_relacion))

        return cursor.fetchone() is not None

    finally:
        conexion.close()

# Revoca una relacion especifica y devuelve si se elimino una fila.
def eliminar_relacion(usuario_id, recurso_id, tipo_relacion="responsable"):
    """Revoca una relacion especifica y devuelve si se elimino una fila."""
    conexion = conectar_db()

    try:
        cursor = conexion.cursor()

        cursor.execute("""
            DELETE FROM relaciones_usuario_recurso
            WHERE usuario_id = ?
            AND recurso_id = ?
            AND tipo_relacion = ?
        """, (usuario_id, recurso_id, tipo_relacion))

        conexion.commit()

        return cursor.rowcount > 0

    finally:
        conexion.close()

# Guarda el intervalo individual; la validacion del formulario queda para 7.5.6.
def actualizar_horario_usuario(usuario_id, horario_inicio, horario_fin):
    """Guarda el intervalo individual; la validacion del formulario queda para 7.5.6."""
    conexion = conectar_db()

    try:
        cursor = conexion.cursor()

        cursor.execute("""
            UPDATE usuarios
            SET horario_inicio = ?,
                horario_fin = ?
            WHERE id = ?
        """, (horario_inicio, horario_fin, usuario_id))

        conexion.commit()

        return cursor.rowcount > 0

    finally:
        conexion.close()


# Actualiza la clasificacion; SQLite restringe los valores permitidos.
def actualizar_clasificacion_recurso(recurso_id, clasificacion):
    """Actualiza la clasificacion; SQLite restringe los valores permitidos."""
    conexion = conectar_db()

    try:
        cursor = conexion.cursor()

        cursor.execute("""
            UPDATE recursos
            SET clasificacion = ?
            WHERE id = ?
        """, (clasificacion, recurso_id))

        conexion.commit()

        return cursor.rowcount > 0

    finally:
        conexion.close()










# Inicializar la base de datos al ejecutar este script directamente
if __name__ == "__main__":
    crear_tablas()
    agregar_columna_password_hash()
    agregar_atributos_abac()
    print("Base de datos inicializada correctamente.")