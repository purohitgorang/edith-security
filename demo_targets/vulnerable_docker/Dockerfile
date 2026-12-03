# Sample vulnerable Dockerfile for AegisAudit demonstration
FROM python:latest

WORKDIR /app

# VULNERABILITY: Mounting docker socket grants container root control of host
RUN mkdir -p /var/run && touch /var/run/docker.sock

COPY . .

# VULNERABILITY: Running container explicitly as root
USER root

CMD ["python", "app.py"]
