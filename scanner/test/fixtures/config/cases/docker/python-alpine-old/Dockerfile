ARG PY=3.11
# pqshift:expect-next config.docker.python-runtime-old
FROM python:${PY}-alpine3.19
RUN pip install --no-cache-dir uvicorn
CMD ["uvicorn", "main:app"]
