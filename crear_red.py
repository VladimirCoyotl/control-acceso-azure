"""Inicialización manual del inventario simulado."""
from database import crear_tablas
from red import inicializar_red
if __name__=='__main__':
    crear_tablas()
    inicializar_red()
    print('Infraestructura simulada inicializada.')
