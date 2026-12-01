# Imagen base de Python para Linux
FROM python:3.14-slim

# Configuración del entorno de Python
ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

# Directorio de trabajo
WORKDIR /app

# Instalar las dependencias
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copiar el código del proyecto
COPY . .

# Crear un usuario sin privilegios de administrador
RUN useradd --create-home appuser \
    && mkdir -p /data \
    && chown -R appuser:appuser /app /data

USER appuser

# Configuración para Azure
ENV CONTROL_ACCESO_DB=/data/control_acceso.db
ENV HTTPS_ONLY=1

# Puerto de la aplicación
EXPOSE 8000

# Iniciar Flask mediante Gunicorn
CMD ["gunicorn", "--bind", "0.0.0.0:8000", "--workers", "1", "--timeout", "120", "app:app"]