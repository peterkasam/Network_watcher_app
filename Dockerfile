# Tracker - network device inventory
#
# Build:  docker build -t tracker .
# Run (Linux host; see compose.yaml for the same thing as a file):
#   docker run -d --name tracker --network host -v tracker-data:/data tracker
#
# --network host is required: Tracker pings the LAN and reads the ARP table, and in
# Docker's default bridge network it would only see Docker's own internal network.
# Docker Desktop on macOS/Windows runs containers in a VM, so scanning won't find your
# LAN there; run it on a Linux machine, or run "python app.py" directly instead.

FROM python:3.12-slim

# The Linux versions of the commands scanner.py runs:
#   ping (iputils-ping), ip (iproute2), dig for Bonjour names (dnsutils),
#   nmblookup for NetBIOS names (samba-common-bin)
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
         iputils-ping iproute2 dnsutils samba-common-bin \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Copy the requirements on their own first: Docker caches this layer, so changing the
# code later doesn't re-run pip install.
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# The device list lives on a volume, so it survives rebuilding the container.
ENV TRACKER_DB=/data/devices.db \
    PYTHONUNBUFFERED=1
VOLUME /data

# With --network host, 127.0.0.1 is the host's own localhost, so the page stays
# private to that machine. Reach it from elsewhere with an SSH tunnel:
#   ssh -N -L 5050:127.0.0.1:5050 you@that-machine
EXPOSE 5050

CMD ["python", "app.py"]
