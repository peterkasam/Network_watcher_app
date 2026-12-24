"""Finds the devices on the local network.

1. Work out which network this computer is on, such as 192.168.1.0/24.
2. Ping every address in it.
3. Read the ARP table, where the computer keeps the hardware (MAC) address of
   each neighbour that answered.
4. Look up each device's name and maker, and guess what type it is.
"""

from __future__ import annotations

import ipaddress
import json
import os
import platform
import re
import socket
import subprocess
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from netaddr import EUI
from netaddr.core import NotRegisteredError

SYSTEM = platform.system()  # "Darwin" (macOS), "Linux" or "Windows"
MAX_ADDRESSES = 1024        # avoids sweeping a huge office network by accident

DEVICE_TYPES = [
    "Router", "Computer", "Phone", "Tablet", "Printer", "TV / Streaming",
    "Camera", "Smart home", "Game console", "Storage", "Network gear", "Unknown",
]

# Each rule is (type, words to look for). The first match wins.
NAME_RULES = [
    ("Phone", ["iphone", "android", "pixel", "galaxy"]),
    ("Tablet", ["ipad", "tablet"]),
    ("Computer", ["macbook", "imac", "macmini", "mac-mini", "laptop", "desktop", "thinkpad"]),
    ("Printer", ["printer", "laserjet", "officejet", "epson", "brother"]),
    ("TV / Streaming", ["appletv", "apple-tv", "roku", "chromecast", "bravia", "firetv", "sonos"]),
    ("Camera", ["camera", "ipcam", "doorbell"]),
    ("Game console", ["playstation", "xbox", "nintendo"]),
    ("Storage", ["synology", "diskstation", "qnap"]),
    ("Smart home", ["alexa", "homepod", "thermostat", "shelly", "tasmota", "philips-hue"]),
]
VENDOR_RULES = [
    ("Printer", ["seiko epson", "brother industries", "canon inc", "lexmark"]),
    ("TV / Streaming", ["roku", "sonos", "vizio"]),
    ("Camera", ["hikvision", "dahua", "axis communications", "reolink"]),
    ("Game console", ["nintendo", "sony interactive"]),
    ("Storage", ["synology", "qnap"]),
    ("Smart home", ["espressif", "tuya", "signify", "nest labs", "ecobee",
                    "ajax systems", "alertme", "amazon"]),
    ("Network gear", ["cisco", "ubiquiti", "netgear", "tp-link", "aruba", "juniper", "eero"]),
    ("Computer", ["raspberry pi", "intel corp", "dell", "lenovo", "micro-star"]),
]
# An open port is a clue too, because each service listens on a well-known one.
PORT_RULES = [
    (62078, "Phone"),          # iPhone / iPad sync
    (9100, "Printer"),
    (8009, "TV / Streaming"),  # Chromecast
    (554, "Camera"),           # RTSP video
    (3389, "Computer"),        # Windows Remote Desktop
    (445, "Computer"),         # file sharing
]


def run(*command, timeout=10):
    """Run a system command and return what it printed, or "" if it failed."""
    try:
        result = subprocess.run(command, capture_output=True, text=True,
                                errors="replace", timeout=timeout)
        return result.stdout
    except (OSError, subprocess.TimeoutExpired):
        return ""


# ---------- Step 1: which network are we on? ----------

def parse_ifconfig(text):
    """Read macOS ifconfig output into a list of (ip, prefix length, mac)."""
    found = []
    # Every interface starts at the left margin, and its details are indented.
    for block in re.split(r"\n(?=\S)", text):
        mac = re.search(r"\bether (\S+)", block)
        inet = re.search(r"\binet (\S+) netmask 0x([0-9a-f]{8})", block)
        if mac and inet:  # VPN tunnels and loopback have no MAC, so they drop out
            prefix = bin(int(inet[2], 16)).count("1")
            found.append((inet[1], prefix, normalise_mac(mac[1])))
    return found


def parse_ip_json(text):
    """Read Linux "ip -j -4 addr" output into the same shape."""
    found = []
    for link in json.loads(text or "[]"):
        for address in link.get("addr_info", []):
            if link.get("link_type") == "ether" and "local" in address:
                mac = Path("/sys/class/net", link["ifname"], "address")
                mac = normalise_mac(mac.read_text().strip()) if mac.exists() else None
                found.append((address["local"], address["prefixlen"], mac))
    return found


def default_ip():
    """The IP this computer uses for outside traffic. No data is actually sent."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        try:
            sock.connect(("192.0.2.1", 80))
            return sock.getsockname()[0]
        except OSError:
            return None


def find_network():
    """Return (network, this computer's IP, this computer's MAC)."""
    main_ip = default_ip()
    if SYSTEM == "Darwin":
        interfaces = parse_ifconfig(run("/sbin/ifconfig"))
    elif SYSTEM == "Linux":
        interfaces = parse_ip_json(run("ip", "-j", "-4", "addr"))
    else:  # Windows: assume the usual home network size
        mac = ":".join(re.findall("..", f"{uuid.getnode():012x}"))
        interfaces = [(main_ip, 24, mac)] if main_ip else []

    chosen = os.environ.get("TRACKER_NETWORK")
    if chosen:
        network = ipaddress.ip_network(chosen, strict=False)
        own = next((i for i in interfaces if ipaddress.ip_address(i[0]) in network),
                   (None, None, None))
    elif interfaces:
        # Prefer the main connection. With a VPN on, that is the tunnel and not in
        # the list, so use the first real network card instead.
        own = next((i for i in interfaces if i[0] == main_ip), interfaces[0])
        network = ipaddress.ip_network(f"{own[0]}/{own[1]}", strict=False)
    else:
        raise RuntimeError("No network connection found. Set TRACKER_NETWORK, "
                           "for example 192.168.1.0/24.")

    if network.version != 4 or network.num_addresses > MAX_ADDRESSES:
        raise RuntimeError(f"{network} is too large to scan. Set TRACKER_NETWORK to a "
                           "smaller IPv4 range, for example 192.168.1.0/24.")
    return network, own[0], own[2]


def find_gateway():
    """The router's IP address, if we can tell."""
    if SYSTEM == "Darwin":
        match = re.search(r"gateway: ([\d.]+)", run("/sbin/route", "-n", "get", "default"))
    elif SYSTEM == "Linux":
        match = re.search(r"default via ([\d.]+)", run("ip", "route"))
    else:
        match = re.search(r"0\.0\.0\.0\s+0\.0\.0\.0\s+([\d.]+)", run("route", "print", "-4"))
    return match[1] if match else None


# ---------- Steps 2 and 3: who is there? ----------

def ping(ip):
    """True if the address answers one ping within a second."""
    if SYSTEM == "Windows":
        return "TTL=" in run("ping", "-n", "1", "-w", "1000", ip)
    wait = "1000" if SYSTEM == "Darwin" else "1"  # macOS counts in milliseconds
    return "ttl=" in run("ping", "-c", "1", "-W", wait, ip)


# Recent macOS versions treat MAC addresses as private. A program without Local
# Network access gets this placeholder instead of the real address, and an empty
# ARP table. Homebrew's Python is such a program; Apple's /usr/bin/python3 is not.
HIDDEN_MAC = "02:00:00:00:00:00"
MAC_HIDDEN_WARNING = (
    "macOS is hiding MAC addresses from this copy of Python, so makers and most names "
    "can't be found. Rebuild the environment with Apple's Python: "
    "rm -rf .venv && /usr/bin/python3 -m venv .venv && "
    ".venv/bin/pip install -r requirements.txt")


def normalise_mac(mac):
    """Turn 0:1c:B3:9:85:15 or 00-1C-B3-09-85-15 into 00:1c:b3:09:85:15.
    The macOS placeholder becomes None, because it isn't a real address."""
    mac = ":".join(part.zfill(2) for part in re.split("[:-]", mac.lower()))
    return None if mac == HIDDEN_MAC else mac


def parse_arp(text):
    """Pull {ip: mac} out of ARP output from macOS, Linux or Windows."""
    table = {}
    for line in text.splitlines():
        ip = re.search(r"\d+\.\d+\.\d+\.\d+", line)
        mac = re.search(r"\b[0-9a-fA-F]{1,2}(?:[:-][0-9a-fA-F]{1,2}){5}\b", line)
        if ip and mac and "FAILED" not in line and normalise_mac(mac[0]):
            table[ip[0]] = normalise_mac(mac[0])
    return table


def read_arp():
    if SYSTEM == "Darwin":
        return parse_arp(run("/usr/sbin/arp", "-an"))
    if SYSTEM == "Linux":
        return parse_arp(run("ip", "-4", "neigh"))
    return parse_arp(run("arp", "-a"))


# ---------- Step 4: what is it? ----------

JUNK_NAMES = {"none", "(none)", "localhost", "unknown", "android"}


def clean_name(name):
    """Drop endings like .local or .home, and answers that aren't really a name."""
    name = re.sub(r"\.(local|lan|home|localdomain)$", "", (name or "").strip().rstrip("."),
                  flags=re.IGNORECASE)
    if not name or name.lower() in JUNK_NAMES or re.fullmatch(r"[\d.]+", name):
        return None
    return name


def ask_dns(ip):
    """Reverse DNS: the router often knows the names its devices gave it."""
    try:
        return socket.gethostbyaddr(ip)[0]
    except OSError:
        return None


def ask_bonjour(ip):
    """Apple devices, printers and many smart devices answer to their own name over
    multicast DNS (Bonjour), on port 5353, even when the router doesn't know it."""
    if SYSTEM == "Windows":
        return None
    out = run("dig", "+short", "+time=1", "+tries=1", "-x", ip,
              "-p", "5353", "@224.0.0.251", timeout=3)
    return next((line for line in out.splitlines() if line and not line.startswith(";")), None)


def ask_netbios(ip):
    """Windows PCs and Samba file servers answer with their NetBIOS name."""
    if SYSTEM == "Darwin":
        match = re.search(r"^Server:\s*(\S+)", run("/usr/bin/smbutil", "status", ip, timeout=3), re.M)
    elif SYSTEM == "Linux":  # the first unique (not <GROUP>) name
        match = re.search(r"^\s+(\S+)\s+<00> -", run("nmblookup", "-A", ip, timeout=3), re.M)
    else:
        return None
    return match[1] if match else None


def find_hostname(ip):
    """Ask each way of naming a device in turn, and keep the first real answer."""
    for ask in (ask_dns, ask_bonjour, ask_netbios):
        name = clean_name(ask(ip))
        if name:
            return name
    return None


# Legal endings that make a maker's name long without saying more.
COMPANY_ENDINGS = {"inc", "incorporated", "ltd", "limited", "llc", "co", "corp", "corporate",
                   "corporation", "company", "gmbh", "ag", "sa", "bv", "plc", "pte", "dmcc",
                   "kk", "oy", "ab", "srl", "spa", "technologies"}


def short_vendor(org):
    """"Ajax Systems DMCC" -> "Ajax Systems", "Apple, Inc." -> "Apple"."""
    words = re.split(r"[\s,]+", org.strip())
    while len(words) > 1 and words[-1].lower().strip(".()") in COMPANY_ENDINGS:
        words.pop()
    short = re.sub(r"\.com$", "", " ".join(words), flags=re.IGNORECASE)
    return short.title() if short.isupper() else short


# How each type reads after a maker's name, as in "Ajax Systems smart home device".
TYPE_WORDS = {"TV / Streaming": "TV / streaming device", "Smart home": "smart home device",
              "Network gear": "network device", "Storage": "storage device", "Unknown": "device"}


def make_name(hostname, vendor, mac, device_type):
    """The device's own name if we found one. Otherwise build one from the MAC:
    who made it and what it seems to be, plus the MAC's last two bytes, so that
    three identical sensors still get three different names."""
    if hostname:
        return hostname
    what = TYPE_WORDS.get(device_type, device_type.lower())
    if vendor:
        base = f"{short_vendor(vendor)} {what}"
    elif mac and is_private_mac(mac):
        base = f"Private {what}"  # a randomised MAC hides the maker
    elif device_type != "Unknown":
        base = what[0].upper() + what[1:]
    else:
        base = "Unnamed device"
    return f"{base} · {mac[-5:]}" if mac else base


def is_private_mac(mac):
    """Phones often use a made-up MAC for privacy. One bit in it says so."""
    return bool(int(mac[:2], 16) & 0b10)


def find_vendor(mac):
    """The first half of a MAC identifies the maker. netaddr holds the list."""
    if not mac or is_private_mac(mac):
        return None
    try:
        return EUI(mac).oui.registration().org
    except NotRegisteredError:
        return None


def port_is_open(ip, port):
    try:
        with socket.create_connection((ip, port), timeout=0.4):
            return True
    except OSError:
        return False


def match_rules(text, rules):
    text = (text or "").lower()
    for device_type, words in rules:
        if any(word in text for word in words):
            return device_type
    return None


def guess_type(ip, hostname, vendor, gateway, own_ip):
    """Try the strongest clue first and stop at the first answer."""
    if ip == gateway:
        return "Router"
    if ip == own_ip:
        return "Computer"
    guess = match_rules(hostname, NAME_RULES)
    if guess:
        return guess
    for port, device_type in PORT_RULES:
        if port_is_open(ip, port):
            return device_type
    return match_rules(vendor, VENDOR_RULES) or "Unknown"


def describe(ip, mac, gateway, own_ip):
    """Collect everything we know about one address into a dictionary."""
    hostname = clean_name(socket.gethostname()) if ip == own_ip else find_hostname(ip)
    vendor = find_vendor(mac)
    device_type = guess_type(ip, hostname, vendor, gateway, own_ip)
    return {"ip": ip, "mac": mac, "vendor": vendor, "type": device_type,
            "name": make_name(hostname, vendor, mac, device_type)}


def scan():
    """Scan the network. Returns (list of device dictionaries, warning or None)."""
    network, own_ip, own_mac = find_network()
    gateway = find_gateway()
    addresses = [str(ip) for ip in network.hosts()]

    # A ping mostly waits, so 64 threads can wait at the same time.
    with ThreadPoolExecutor(max_workers=64) as pool:
        answered = dict(zip(addresses, pool.map(ping, addresses)))
        arp = read_arp()
        neighbours_found = bool(arp)  # before we add this computer's own entry
        if own_ip:
            arp[own_ip] = own_mac
        # Some devices ignore pings but still show up in the ARP table.
        present = [ip for ip in addresses if answered[ip] or ip in arp]
        devices = list(pool.map(lambda ip: describe(ip, arp.get(ip), gateway, own_ip), present))

    # Devices answered, yet we learnt no MACs at all: macOS is hiding them.
    hidden = SYSTEM == "Darwin" and ((own_ip and not own_mac) or
                                     (any(answered.values()) and not neighbours_found))
    return devices, MAC_HIDDEN_WARNING if hidden else None


if __name__ == "__main__":  # "python scanner.py" prints one scan, handy for testing
    found, warning = scan()
    for d in found:
        print(f"{d['ip']:<16} {str(d['mac']):<18} {d['type']:<15} {d['name']}")
    if warning:
        print("\nWarning:", warning)
