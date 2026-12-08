FROM python:3.12-slim

RUN useradd --create-home --shell /usr/sbin/nologin appuser
WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app.py .
USER appuser

EXPOSE 8443
CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8443", "--ssl-keyfile", "/certs/orders-api.key", "--ssl-certfile", "/certs/orders-api.crt", "--ssl-ca-certs", "/certs/ca.crt", "--ssl-cert-reqs", "2"]
