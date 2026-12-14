FROM python:3.12-slim
WORKDIR /srv
RUN useradd --create-home --uid 10001 authgate
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app ./app
RUN mkdir /data && chown authgate /data
USER authgate
ENV AUTHGATE_DB=/data/authgate.db AUTHGATE_KEY=/data/signing_key.pem
EXPOSE 8000
HEALTHCHECK CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8000/healthz')"
CMD ["uvicorn", "app.main:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000"]
