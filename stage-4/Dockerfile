FROM python:3.13-slim

WORKDIR /app

COPY app.py /app/app.py
RUN mkdir -p /app/data

ENV PORT=8080 \
    DATA_DIR=/app/data \
    PYTHONUNBUFFERED=1

EXPOSE 8080

CMD ["python", "app.py"]
