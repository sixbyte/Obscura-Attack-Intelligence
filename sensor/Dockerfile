# ---- build stage: install dependencies into an isolated venv -------------
FROM python:3.13-slim-bookworm AS build
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
COPY requirements.txt /tmp/requirements.txt
RUN python -m venv /venv \
 && /venv/bin/pip install --no-cache-dir --require-virtualenv -r /tmp/requirements.txt
RUN /venv/bin/pip uninstall -y pip setuptools wheel 2>/dev/null; true

# ---- runtime stage --------------------------------------------------------
FROM python:3.13-slim-bookworm
# remove tools an intruder could abuse if the python process were ever compromised
RUN rm -f /usr/bin/apt* /usr/bin/dpkg* \
 && pip uninstall -y pip setuptools wheel 2>/dev/null || true \
 && groupadd -g 10001 hp \
 && useradd -u 10001 -g hp -M -d /nonexistent -s /usr/sbin/nologin hp \
 && mkdir -p /data/logs && chown -R 10001:10001 /data && chmod 750 /data /data/logs \
 # sensor-control volume: written by the admin UI (uid 10002), mounted read-only here
 && mkdir -p /control && chown 10002:10002 /control && chmod 755 /control
COPY --from=build /venv /venv
COPY --chown=root:root --chmod=0644 credentials.txt /app/credentials.txt
COPY --chown=root:root hp /app/hp
RUN chmod -R a-w,a+rX /app
ENV PATH=/venv/bin:$PATH
WORKDIR /app
USER 10001:10001
EXPOSE 8080 8443 2222 4445 10389 10636 5985 5986
# -B: no .pyc writes (read-only rootfs), -E: ignore PYTHON* env, -s: no user site
ENTRYPOINT ["/venv/bin/python", "-B", "-E", "-s", "-m", "hp.main"]
