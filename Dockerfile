FROM python:3.11-slim

WORKDIR /app

COPY app/requirements.txt .
RUN apt-get update && apt-get install -y --no-install-recommends build-essential zlib1g-dev && \
    pip install --no-cache-dir -r requirements.txt && \
    apt-get remove -y build-essential && apt-get autoremove -y

COPY app/ .

EXPOSE 8000

# INTENTIONAL: rodando como root — Checkov vai detectar CKV_DOCKER_2
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
