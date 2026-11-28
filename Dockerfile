
FROM python:3.12-alpine

WORKDIR /app

COPY app.py /app/app.py
COPY static /app/static

ENV HTTP_PORT=8090

EXPOSE 8090

CMD ["python3", "/app/app.py"]
