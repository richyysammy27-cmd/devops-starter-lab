FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1

ENV APP_ENV=development
ENV APP_VERSION=0.1.0
ENV ALLOWED_ORIGINS=*

WORKDIR /app

COPY app/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app/ .

EXPOSE 8080

CMD ["gunicorn", "--bind", "0.0.0.0:8080", "main:app"]
