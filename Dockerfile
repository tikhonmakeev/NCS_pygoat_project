# Use with the remediated app/app.py and app/requirements.txt.
FROM alpine:3.25.0@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc AS builder
RUN apk add --no-cache python3 py3-pip
COPY app/requirements.txt /tmp/requirements.txt
RUN python3 -m venv /opt/venv \
    && /opt/venv/bin/python -m pip install --no-cache-dir -r /tmp/requirements.txt \
    && /opt/venv/bin/python -m pip uninstall -y pip

FROM alpine:3.25.0@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc
RUN apk add --no-cache python3 ca-certificates
WORKDIR /app
COPY --from=builder /opt/venv /opt/venv
COPY app/app.py ./app.py
ARG APP_VERSION=dev
ENV APP_VERSION=$APP_VERSION
LABEL org.opencontainers.image.revision=$APP_VERSION
USER 65532:65532
EXPOSE 5000
HEALTHCHECK --interval=30s --timeout=3s CMD /opt/venv/bin/python -c "import urllib.request; urllib.request.urlopen('http://localhost:5000/healthz', timeout=2)"
CMD ["/opt/venv/bin/python", "app.py"]
