# A hardened container image for running the honeypot in isolation.
# Containerising it means a flaw in the honeypot is confined to a throwaway
# container, not your host — which is exactly how a honeypot should be run.

# Pin a slim, specific base image. "slim" = smaller attack surface.
FROM python:3.13-slim

# Create an unprivileged user so the honeypot never runs as root.
RUN useradd --create-home --shell /usr/sbin/nologin honey

# Copy only what we need (the package), owned by the unprivileged user.
WORKDIR /app
COPY --chown=honey:honey honeypot/ ./honeypot/

# Drop to the unprivileged user for everything from here on.
USER honey

# Write logs to a path that is easy to mount as a volume.
# (Bind-mount a host directory here to keep captured data: -v $PWD/logs:/data)
VOLUME ["/data"]

# Default command: capture + boomerang, listening on all interfaces INSIDE the
# container (safe — the container's network is isolated; you choose what to
# publish with `docker run -p`). Override the CMD to change options.
ENTRYPOINT ["python", "-m", "honeypot"]
CMD ["run", "--host", "0.0.0.0", "--ports", "2222", "--boomerang", "--log-dir", "/data"]
