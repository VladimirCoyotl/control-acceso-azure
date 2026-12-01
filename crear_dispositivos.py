"""Inicializa los tres dispositivos ficticios sin duplicarlos."""
from database import crear_tablas
from dispositivos_iot import inicializar_iot
if __name__ == '__main__':
    crear_tablas()
    inicializar_iot()
    print('Inventario IoT inicializado.')
