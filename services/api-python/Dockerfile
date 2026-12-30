FROM python:3.12.16-alpine3.25

WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN apk upgrade --no-cache
COPY requirements.txt .
RUN pip install --no-cache-dir --upgrade pip==26.1.2 \
    && pip install --no-cache-dir --only-binary=:all: -r requirements.txt \
    && python -c 'import flask, flask_wtf, psycopg, gunicorn' \
    && pip uninstall -y pip

COPY app.py .
RUN --mount=type=bind,source=test_security.py,target=/tmp/test_security.py \
    PYTHONPATH=/app python /tmp/test_security.py
EXPOSE 8000
USER 65532:65532

CMD ["gunicorn", "--bind", "0.0.0.0:8000", "--workers", "2", "app:app"]
