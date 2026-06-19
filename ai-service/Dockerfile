FROM python:3.12-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN apt-get update && apt-get install -y --no-install-recommends \
        gcc libffi-dev \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

EXPOSE 8888
# Docker socket is mounted at runtime for containment actions.
CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8888", "--timeout-keep-alive", "120"]
