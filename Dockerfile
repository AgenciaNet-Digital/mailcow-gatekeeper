FROM python:3.13-alpine

# tzdata makes TZ work for log timestamps and expiry dates.
RUN apk add --no-cache tzdata

ARG VERSION=dev
ENV APP_VERSION=${VERSION} \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY mailcow_gatekeeper/ ./mailcow_gatekeeper/

# Healthy while the postfix log is being followed and the access map updates succeed.
# Checked every 5 minutes; every 30 seconds during the first 5 minutes after start.
HEALTHCHECK --interval=5m --timeout=10s --start-period=5m --start-interval=30s --retries=2 \
    CMD ["python", "-m", "mailcow_gatekeeper", "healthcheck"]

CMD ["python", "-m", "mailcow_gatekeeper"]
