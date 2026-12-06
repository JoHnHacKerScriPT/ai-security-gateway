# Base image pinned by digest: the 3.12-slim tag is re-pointed on every
# rebuild upstream, the digest always means the exact same image. To update:
#   docker buildx imagetools inspect python:3.12-slim   (copy the "Digest:")
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

WORKDIR /app

# APP_ENV=production baked in: the image is safe by default even if whoever
# runs it forgets to set it. docker-compose.dev.yml overrides it.
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    APP_ENV=production

# requirements.lock pins every package, transitive ones included, to exact
# versions AND sha256 hashes: a tampered or swapped package on PyPI fails the
# install instead of landing in the image. Regenerate after editing
# requirements.txt (see the header comment in requirements.lock). The lock
# covers Python 3.12-3.14, so the base image can move to 3.13/3.14-slim
# (pinned by digest the same way) without regenerating it.
COPY requirements.lock .
RUN pip install --no-cache-dir --require-hashes --no-deps -r requirements.lock

COPY app ./app

RUN useradd --create-home --uid 10001 appuser
USER appuser

EXPOSE 8000

# No --reload: production settings. For live reload during development use
# docker-compose.dev.yml.
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
