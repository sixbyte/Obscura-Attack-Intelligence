FROM python:3.13-slim-bookworm AS build
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
COPY requirements.txt /tmp/requirements.txt
RUN python -m venv /venv \
 && /venv/bin/pip install --no-cache-dir --require-virtualenv -r /tmp/requirements.txt
RUN /venv/bin/pip uninstall -y pip setuptools wheel 2>/dev/null; true

FROM python:3.13-slim-bookworm
RUN rm -f /usr/bin/apt* /usr/bin/dpkg* \
 && pip uninstall -y pip setuptools wheel 2>/dev/null || true \
 && groupadd -g 10002 hpadmin \
 && useradd -u 10002 -g hpadmin -M -d /nonexistent -s /usr/sbin/nologin hpadmin \
 && mkdir -p /data /sensor/logs /official /sync /enrich && chown 10002:10002 /data /official /sync /enrich \
 && chmod 700 /data /official && chmod 750 /sync /enrich \
 # sensor-control volume: written by the admin UI, read-only for the sensor (same owner/mode in both images)
 && mkdir -p /control && chown 10002:10002 /control && chmod 755 /control \
 # same owner/mode as in the sensor image so the shared volume is initialised identically
 && chown 10001:10001 /sensor/logs && chmod 750 /sensor/logs
COPY --from=build /venv /venv
COPY --chown=root:root hpadmin /app/hpadmin
RUN chmod -R a-w,a+rX /app
ENV PATH=/venv/bin:$PATH
WORKDIR /app
USER 10002:10002
EXPOSE 8000
ENTRYPOINT ["/venv/bin/python", "-B", "-E", "-s", "-m", "hpadmin.app"]
