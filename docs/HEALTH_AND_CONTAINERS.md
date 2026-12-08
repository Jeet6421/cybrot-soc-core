# Health Checks and Containers

## Health endpoint

The application exposes `GET /healthz`. It is public and needs no session, because it is not under `/api/`.

- `200 {"status":"ok"}`: the application can reach the database.
- `503 {"status":"unavailable"}`: the readiness check failed.

The response never includes a database URL, host, driver error or credential.

## Container controls

These controls are in `docker-compose.yml` and `Dockerfile` today. Keep them when you change either file.

- The app image runs as UID 10001 (`Dockerfile`).
- The migrate, app, worker and nginx containers use read-only root filesystems.
- Every service sets `no-new-privileges`. Every service except the database also drops all Linux capabilities (`cap_drop: ALL`).
- The database runs on `soc_internal`, which is an internal network with no route to the host or the internet,
  and has no published port.
- Only nginx is published, on ports 443 and 80 (the port 80 listener redirects to HTTPS).
- TLS private keys live in `nginx/tls/`, which is git-ignored.
- Lab endpoints are disabled by default (`LAB_ENDPOINTS=0`).
- The app containers receive only the runtime `soc_app` connection. The owner password and
  `MIGRATE_DATABASE_URL` are given only to the migrate service.
