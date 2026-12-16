FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8080 \
    SMS_DATA_DIR=/data

WORKDIR /app
COPY sms_hub ./sms_hub

VOLUME ["/data"]
EXPOSE 8080
CMD ["python3", "-m", "sms_hub.server", "--host", "0.0.0.0"]
