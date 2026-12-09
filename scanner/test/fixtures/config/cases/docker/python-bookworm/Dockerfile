# pqshift:expect-next config.docker.python-runtime-old
FROM python:3.12-slim-bookworm
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
CMD ["gunicorn", "-b", "0.0.0.0:8443", "--certfile", "cert.pem", "--keyfile", "key.pem", "app:app"]
