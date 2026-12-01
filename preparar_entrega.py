"""Crea una base de demostración independiente; nunca borra la de desarrollo."""
import os
from pathlib import Path
from getpass import getpass
from database import crear_tablas, agregar_columna_password_hash, agregar_atributos_abac, agregar_usuario, actualizar_clasificacion_recurso, obtener_recursos
from crear_recursos import crear_recursos_iniciales
from mfa import inicializar_mfa
from dispositivos_iot import inicializar_iot
from red import inicializar_red
from auditoria import inicializar_auditoria

if __name__ == '__main__':
    destino=Path(__file__).with_name('entrega.db')
    correo=input('Correo ficticio del administrador: ').strip()
    clave=getpass('Contraseña (12–256 caracteres): ')
    if correo.count('@')!=1 or not all(correo.split('@')) or any(x.isspace() for x in correo) or not 12<=len(clave)<=256 or clave!=getpass('Confirmar: '):
        raise SystemExit('Datos inválidos.')
    # Creación exclusiva: no sobrescribe archivos existentes.
    with destino.open('xb'): pass
    os.environ['CONTROL_ACCESO_DB']=str(destino)
    crear_tablas(); agregar_columna_password_hash(); agregar_atributos_abac()
    crear_recursos_iniciales()
    for r in obtener_recursos():
        if r['nombre'] in ('Laboratorio de informatica','Material academico'):
            actualizar_clasificacion_recurso(r['id'],'Interno')
    inicializar_mfa(); inicializar_iot(); inicializar_red(); inicializar_auditoria()
    agregar_usuario('Administrador de prueba',correo,'Administrador','Activo','Laboratorio',clave,'00:00','23:59')
    print('Base nueva:',destino)
