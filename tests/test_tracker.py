import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))
import app as web
import database
import scanner

IFCONFIG = """lo0: flags=8049<UP,LOOPBACK> mtu 16384
\tinet 127.0.0.1 netmask 0xff000000
en0: flags=8863<UP,BROADCAST> mtu 1500
\tether 3c:22:fb:1:2:3
\tinet6 fe80::1%en0 prefixlen 64
\tinet 192.168.1.20 netmask 0xffffff00 broadcast 192.168.1.255
utun3: flags=8051<UP,POINTOPOINT> mtu 1380
\tinet 100.64.0.5 --> 100.64.0.5 netmask 0xffffffff
"""


def device(ip="192.168.1.9", mac="3c:22:fb:00:00:01", name="Laptop", kind="Computer"):
    return {"ip": ip, "mac": mac, "name": name, "type": kind, "vendor": None}


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "DB_PATH", str(tmp_path / "t.db"))
    database.init_db()
    return web.app.test_client()


def test_mac_interface_and_vpn(monkeypatch):
    monkeypatch.setattr(scanner, "SYSTEM", "Darwin")
    monkeypatch.setattr(scanner, "run", lambda *c: IFCONFIG)
    monkeypatch.setattr(scanner, "default_ip", lambda: "100.64.0.5")  # VPN is on
    monkeypatch.delenv("TRACKER_NETWORK", raising=False)
    network, ip, mac = scanner.find_network()
    assert (str(network), ip, mac) == ("192.168.1.0/24", "192.168.1.20", "3c:22:fb:01:02:03")


def test_arp_formats():
    text = """? (192.168.1.1) at 0:1c:b3:9:85:15 on en0 ifscope [ethernet]
? (192.168.1.7) at (incomplete) on en0 ifscope [ethernet]
192.168.1.2 dev eth0 lladdr 00:1c:b3:09:85:16 REACHABLE
192.168.1.3 dev eth0 FAILED
  192.168.1.4           00-1c-b3-09-85-17     dynamic"""
    assert scanner.parse_arp(text) == {
        "192.168.1.1": "00:1c:b3:09:85:15", "192.168.1.2": "00:1c:b3:09:85:16",
        "192.168.1.4": "00:1c:b3:09:85:17"}


def test_vendor_and_type(monkeypatch):
    monkeypatch.setattr(scanner, "port_is_open", lambda ip, port: False)
    assert "Apple" in scanner.find_vendor("00:1c:b3:09:85:15")
    assert scanner.find_vendor("da:a1:19:00:00:01") is None
    guess = lambda ip, host=None, vendor=None: scanner.guess_type(ip, host, vendor, "10.0.0.1", "10.0.0.2")
    assert guess("10.0.0.1") == "Router"
    assert guess("10.0.0.2") == "Computer"
    assert guess("10.0.0.3", "Alexs-iPhone.local") == "Phone"
    assert guess("10.0.0.4", None, "Espressif Inc.") == "Smart home"
    assert guess("10.0.0.5") == "Unknown"


def test_new_ip_keeps_one_row_and_old_devices_stay(client):
    start = datetime.now(timezone.utc) - timedelta(hours=2)
    database.save_scan([device(), device("192.168.1.10", "aa:00:00:00:00:02", "Phone")], start)
    database.save_scan([device("192.168.1.30")])
    rows = database.list_devices()
    assert [(r["ip"], r["online"]) for r in rows] == [("192.168.1.10", False), ("192.168.1.30", True)]
    assert rows[1]["first_seen"] < rows[1]["last_seen"]


def test_edit_survives_scan_and_page_escapes(client):
    database.save_scan([device(name="<script>x</script>")])
    page = client.get("/").text
    assert "<script>x" not in page and "192.168.1.9" in page
    row = database.list_devices()[0]
    assert client.post(f"/devices/{row['id']}", data={"name": "Office", "type": "Printer"}).status_code == 302
    database.save_scan([device()])
    row = client.get("/api/devices").json[0]
    assert (row["name"], row["type"]) == ("Office", "Printer")
    assert client.post(f"/devices/{row['id']}", data={"type": "Nope"}).status_code == 400
    assert client.post(f"/devices/{row['id']}/delete", headers={"Sec-Fetch-Site": "cross-site"}).status_code == 403
    client.post(f"/devices/{row['id']}/delete")
    assert database.list_devices() == []


def test_failed_scan_is_shown(client, monkeypatch):
    def fail():
        raise RuntimeError("no network")
    monkeypatch.setattr(scanner, "scan", fail)
    web.run_scan()
    assert "no network" in client.get("/").text
    assert not web.status["scanning"]
    web.status["error"] = None


def test_hidden_mac_is_treated_as_missing():
    assert scanner.normalise_mac("2:0:0:0:0:0") is None
    text = """? (192.168.1.1) at 2:0:0:0:0:0 on en0 ifscope [ethernet]
? (192.168.1.2) at 0:1c:b3:9:85:15 on en0 ifscope [ethernet]"""
    assert scanner.parse_arp(text) == {"192.168.1.2": "00:1c:b3:09:85:15"}


def test_hidden_macs_give_a_warning(monkeypatch):
    monkeypatch.setattr(scanner, "SYSTEM", "Darwin")
    monkeypatch.setattr(scanner, "find_network", lambda: (
        scanner.ipaddress.ip_network("10.0.0.0/30"), "10.0.0.2", None))
    monkeypatch.setattr(scanner, "find_gateway", lambda: "10.0.0.1")
    monkeypatch.setattr(scanner, "ping", lambda ip: True)
    monkeypatch.setattr(scanner, "read_arp", dict)  # macOS hands back an empty table
    monkeypatch.setattr(scanner, "describe", lambda ip, mac, gw, own: {"ip": ip, "mac": mac})
    devices, warning = scanner.scan()
    assert len(devices) == 2 and warning == scanner.MAC_HIDDEN_WARNING


def test_names_are_cleaned_and_asked_in_order(monkeypatch):
    assert scanner.clean_name("hub-123.local.") == "hub-123"
    assert scanner.clean_name("none.local.") is None
    assert scanner.clean_name("192.168.1.5") is None
    monkeypatch.setattr(scanner, "ask_dns", lambda ip: None)
    monkeypatch.setattr(scanner, "ask_bonjour", lambda ip: "none.local.")
    monkeypatch.setattr(scanner, "ask_netbios", lambda ip: "OFFICE-PC")
    assert scanner.find_hostname("10.0.0.9") == "OFFICE-PC"


def test_names_built_from_the_mac():
    assert scanner.short_vendor("Ajax Systems DMCC") == "Ajax Systems"
    assert scanner.short_vendor("Apple, Inc.") == "Apple"
    assert scanner.short_vendor("Alertme.com Limited") == "Alertme"
    assert scanner.short_vendor("CLOUD NETWORK TECHNOLOGY SINGAPORE PTE. LTD.") == \
        "Cloud Network Technology Singapore"
    name = scanner.make_name
    assert name("Office-PC", "Dell Inc.", "00:14:22:01:02:03", "Computer") == "Office-PC"
    assert name(None, "Ajax Systems DMCC", "9c:75:6e:00:00:18", "Smart home") == \
        "Ajax Systems smart home device · 00:18"
    assert name(None, None, "76:00:00:00:00:cd", "Unknown") == "Private device · 00:cd"
    assert name(None, None, "00:00:5e:00:00:3d", "Router") == "Router · 00:3d"
    assert name(None, None, None, "Unknown") == "Unnamed device"


def test_ip_row_merges_into_mac_row(client):
    start = datetime.now(timezone.utc) - timedelta(hours=2)
    database.save_scan([device(mac=None)], start)
    row = database.list_devices()[0]
    database.update_device(row["id"], "Kitchen sensor", "Smart home")
    database.save_scan([device()])  # same IP, now with its MAC
    rows = database.list_devices()
    assert len(rows) == 1
    assert (rows[0]["name"], rows[0]["type"], rows[0]["mac"]) == \
        ("Kitchen sensor", "Smart home", "3c:22:fb:00:00:01")
    assert rows[0]["first_seen"] < rows[0]["last_seen"]


def test_page_is_tracker_and_shows_warning_and_private_macs(client):
    database.save_scan([device(), device("192.168.1.10", "76:00:00:00:00:cd", "Phone")])
    web.status["warning"] = scanner.MAC_HIDDEN_WARNING
    page = client.get("/").text
    web.status["warning"] = None
    assert "<title>Tracker</title>" in page
    assert "MACs hidden" in page and "/usr/bin/python3" in page
    assert "Private address, maker hidden" in page  # 76:… has the private bit set
    assert client.get("/static/logo-mono.svg").status_code == 200
