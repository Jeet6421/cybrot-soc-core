FROM python:3.12.16-slim
WORKDIR /app
# Read-only root filesystems are used at runtime, so do not write .pyc files into the image or the mounts.
# The runtime user has no home directory (--no-create-home) and the root filesystem is read-only. HOME=/tmp points tools
# such as gunicorn at the writable /tmp tmpfs instead of /home/soc, which they otherwise try to create.
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/tmp
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
# Run as an unprivileged user. The worker needs no root: its workspaces are tmpfs mounts owned by this user.
RUN useradd --system --uid 10001 --no-create-home soc
USER 10001
EXPOSE 5000
# Worker processes and threads per worker come from the environment (defaults: 1 and 1). Each worker holds its own
# connection pool of up to DB_POOL_MAX connections, so workers x DB_POOL_MAX must stay under PostgreSQL max_connections.
# exec makes gunicorn PID 1, so it receives docker stop's SIGTERM directly.
CMD ["sh", "-c", "exec gunicorn -b 0.0.0.0:5000 -w \"${GUNICORN_WORKERS:-1}\" --threads \"${GUNICORN_THREADS:-1}\" app:app"]
