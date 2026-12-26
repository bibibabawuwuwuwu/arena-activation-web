FROM python:3.13-slim-bookworm
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN apt-get update && apt-get install --no-install-recommends -y git openssh-client ca-certificates \
    && apt-get clean \
    && python -m pip install --no-cache-dir --disable-pip-version-check cryptography==50.0.1 waitress==3.0.2 \
    && useradd --create-home --uid 10001 arena
WORKDIR /srv
COPY arena_relay/app.py arena_relay/repository.py arena_relay/registry.py /srv/arena_relay/
USER arena
EXPOSE 10000
CMD ["python","-m","arena_relay.app"]
