FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

RUN addgroup --system atomicloop && adduser --system --ingroup atomicloop atomicloop
USER atomicloop

EXPOSE 5011

# Note: DATABASE_URL should always be set in Docker deployments (PostgreSQL).
# SQLite is not recommended in containers — the database file is owned by root
# after COPY and is not writable by the atomicloop user without a named volume.
# --no-control-socket: gunicorn 25's control socket defaults to ~/.gunicorn/,
# and the atomicloop system user has no home directory (/nonexistent).
CMD ["gunicorn", "--bind", "0.0.0.0:5011", "--workers", "2", "--timeout", "120", "--no-control-socket", "app:create_app()"]
