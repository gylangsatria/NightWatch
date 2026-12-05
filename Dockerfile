FROM python:3.13-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
        procps iproute2 util-linux hostname systemd auditd iptables lsof \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app.py logcollector.py db.py monitor.py translations.py rules.py ./
COPY templates ./templates
COPY static ./static

COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

EXPOSE 5000

ENTRYPOINT ["/entrypoint.sh"]

