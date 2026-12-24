# Tracker

A Flask page that lists every device on your network: IP address, name, maker, MAC
address, device type, and when it was last seen. It is styled to match PowerShark.

## Run it (macOS)

```
cd ~/Desktop/network-tracker
/usr/bin/python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python app.py
```

Open http://127.0.0.1:5050. The first scan takes under a minute on a home network.
Press Control-C in Terminal to stop. Devices are only recorded while it runs.

Use Apple's `/usr/bin/python3` for the environment, as above. Recent macOS versions treat
MAC addresses as private: other copies of Python, such as Homebrew's, get an empty ARP
table and the placeholder `02:00:00:00:00:00`, so no makers or MAC-based names can be
found. If that happens, the page shows a "MACs hidden" warning with the fix.

Only scan networks you own or have permission to scan. An office network may flag it.

## Settings

Put these in front of the command, for example
`TRACKER_INTERVAL=60 .venv/bin/python app.py`.

| Setting | Default | Meaning |
|---|---|---|
| `TRACKER_NETWORK` | found automatically | Range to scan, such as `192.168.1.0/24` (up to 1,024 addresses) |
| `TRACKER_INTERVAL` | `300` | Seconds to wait between scans |
| `TRACKER_PORT` | `5050` | Port for the web page |
| `TRACKER_HOST` | `127.0.0.1` | Address the page listens on. Keep `127.0.0.1` unless you add a login: anyone who can open the page can rename and remove devices |
| `TRACKER_DB` | `devices.db` next to the code | Where the device list is kept |

## Run it in Docker (Linux)

The repository has a `Dockerfile` and a `compose.yaml`. On a Linux machine with Docker:

```
git clone https://github.com/peterkasam/Network_watcher_app.git
cd Network_watcher_app
docker compose up -d --build
docker compose ps                          # tracker: running
curl -sI http://127.0.0.1:5050 | head -1   # HTTP/1.1 200 OK
```

Or without Compose:

```
docker build -t tracker .
docker run -d --name tracker --network host -v tracker-data:/data --restart unless-stopped tracker
```

- `--network host` (`network_mode: host`) is required. Tracker pings the LAN and reads the
  ARP table; on Docker's default network it would only see Docker's internal network.
- Docker Desktop on macOS and Windows runs containers inside a VM, so there Tracker can't
  see your LAN. Use a Linux machine, or run it directly as described above.
- The device list is kept in the `tracker-data` volume, so it survives rebuilds.
- The page listens on the host's `127.0.0.1` only. To open it from another computer, use
  an SSH tunnel: `ssh -N -L 5050:127.0.0.1:5050 you@linux-machine`, then browse to
  http://127.0.0.1:5050.
- To update: `git pull && docker compose up -d --build`.

## How the Python works

There are three Python files, and each has one job:

    scanner.py  ->  database.py  ->  app.py  ->  your browser
    finds devices   remembers them   shows them

### scanner.py: finding devices

`scan()` at the bottom of the file runs four steps.

1. **Which network am I on?** `find_network()` reads `ifconfig` and gets this
   computer's IP address and network size. Python's `ipaddress` module turns that
   into a list of addresses, usually 254 of them.
2. **Who answers?** `ping()` runs the system `ping` command through `subprocess`.
   One at a time, 254 pings could take over four minutes. `ThreadPoolExecutor` runs
   64 at once, which works well because each thread is mostly waiting.
3. **What are their hardware addresses?** To ping a neighbour, your computer first
   asks for its MAC address and keeps the reply in the ARP table. `parse_arp()`
   pulls the IP and MAC out of each line with regular expressions (`re`). This also
   catches devices that ignore pings.
4. **What are they?** `describe()` gathers the clues for one device in a dictionary:
   - `find_hostname()` asks for the device's own name three ways, and keeps the first
     real answer: reverse DNS (the router), Bonjour/mDNS (the device itself, on port
     5353), then NetBIOS (Windows and Samba). `clean_name()` drops `.local` and junk.
   - `find_vendor()` looks up the maker from the first half of the MAC.
   - `make_name()` uses the device's own name if one was found. Otherwise it builds
     one from the MAC: the maker, the type, and the MAC's last two bytes, such as
     `Ajax Systems smart home device · 00:18`.
   - `guess_type()` checks, in order: is it the router or this computer, does the
     name contain a word like "iphone", is a telltale port open (9100 means a
     printer), and who made it. The first match wins.

### database.py: remembering devices

This uses SQLite, a database in a single file that comes with Python.

- `save_scan()` uses `INSERT ... ON CONFLICT DO UPDATE`: add the device if it is new,
  otherwise update its IP and `last_seen`. Devices missing from a scan are left alone,
  so their `last_seen` stays at the last time they were found.
- Devices are matched by MAC address, because a router can hand out a different IP.
- The `?` marks in the SQL keep data separate from commands, which prevents SQL
  injection.
- `list_devices()` prefers the name and type you typed over the automatic ones.

### app.py: showing devices

- `scanner.scan()` returns the devices and a warning (or None), shown on the page.
- `@app.get("/")` is a decorator. It tells Flask to call the function below it when
  the browser asks for that address. `index()` gets the devices and passes them to
  `render_template()`.
- `templates/index.html` is HTML with Jinja added. It uses PowerShark's colours, fonts
  and components (Tailwind from a CDN), and `static/logo-mono.svg`, the magnifying-glass
  logo, for the header and the browser tab. `static/logo.svg` is the full-colour app tile. `{% for d in devices %}` repeats a
  table row per device, and `{{ d.ip }}` prints a value.
- `@app.post(...)` functions handle the buttons. They save, then redirect to the page,
  so refreshing doesn't submit twice.
- `scan_forever()` runs in a background thread, so the page works during a scan.
  `scan_lock` makes sure only one scan runs at a time.
- `host="127.0.0.1"` means only this computer can open the page.

`/api/devices` returns the same list as JSON.

## Limits

- Device type is a best guess. Use Edit on a row to correct it, and later scans keep
  your correction.
- Phones can use a private MAC address, which hides the maker. If a phone changes that
  address, it appears as a new device.
- A device that has just left can look online for up to about 20 minutes, because
  macOS keeps old ARP entries for a while.
- It sees only the network this computer is on, not other VLANs or subnets.

## Tests

```
.venv/bin/pip install pytest
.venv/bin/python -m pytest
```
