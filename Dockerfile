FROM python:3.12-slim

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --no-cache-dir . \
    && useradd --uid 10001 --create-home scanner

# Run as a non-root user, the same thing the checker asks of your containers.
USER 10001
ENTRYPOINT ["ecs-health-checker"]
CMD ["--help"]
