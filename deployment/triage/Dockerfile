# DAST triage server — self-contained image; data comes from host bind-mounts at /data.
# Build context = project root (so we can copy dast/engine). See docker-compose.yml.
FROM python:3.12-slim

WORKDIR /opt/dast/engine
COPY deployment/requirements.txt /tmp/requirements.txt
COPY deployment/model-requirements.txt /tmp/model-requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt

# the engine + server code (baked); runtime DATA is mounted at /data/runtime, never baked
COPY dast/engine/ /opt/dast/engine/

# externalized assets read via PROJ. In the container PROJ resolves to /opt (no `dast/`
# dir on the module path), so these must sit at /opt/sql and /opt/dast/report-templates.
COPY sql/ /opt/sql/
COPY dast/report-templates/ /opt/dast/report-templates/
# Published targets are read-only instance mounts; they are never baked into this image.

ENV DAST_HIST=/data/runtime \
    DAST_REPORTS=/data/runtime/reports \
    DAST_DB=/data/runtime/history.db \
    TRIAGE_PORT=8770
EXPOSE 8770

# build the findings index once at startup (single process, avoids worker write races), then serve.
# Single worker + threads: keeps Flask-Limiter's in-memory counters authoritative (no cross-worker
# split) and matches this app's tiny concurrency (a handful of sec-team users). Threads cover I/O.
# `umask 007`: the runtime tree is shared with the gateway and the engine through the `dast-spool`
# group, and a file born 644 is readable by the group and writable by nobody but its creator —
# a store shared for reading and single-owner for writing. Set here rather than in compose,
# because an `entrypoint:` override there RESETS this CMD and the container starts nothing.
CMD ["sh", "-c", "umask 007; python3 /opt/dast/engine/dast_engine.py triage board || true; exec gunicorn -b 0.0.0.0:${TRIAGE_PORT} --workers 1 --threads 8 --timeout 60 triage_server:app"]
