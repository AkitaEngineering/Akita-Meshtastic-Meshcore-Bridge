# Akita Meshtastic Meshcore Bridge (AMMB)

**Current release: [2.3.0](https://github.com/AkitaEngineering/Akita-Meshtastic-Meshcore-Bridge/releases/tag/v2.3.0)**

**AMMB** is a flexible and robust software bridge designed by **Akita Engineering** to facilitate seamless, bidirectional communication between Meshtastic LoRa mesh networks and external systems via Serial or MQTT.

This bridge enables interoperability, allowing messages, sensor data (with appropriate translation), and potentially other information to flow between Meshtastic and devices connected via Serial (like MeshCore) or platforms integrated with MQTT.

AMMB targets Linux, including Raspberry Pi 3, Pi 4, and Pi 5. FreeBSD, NetBSD, and OpenBSD deployment instructions are also available. See [DEPLOYMENT.md](DEPLOYMENT.md).

---

## Features

### Core Functionality
- **Bidirectional Message Forwarding:** Relays messages originating from Meshtastic nodes to the configured external system (Serial or MQTT), and vice-versa.  
- **Multiple External Transports:** Supports connecting to the external system via:  
  - **Direct Serial:** Interfaces directly with devices (like MeshCore) via standard RS-232/USB serial ports.  
  - **MQTT:** Connects to an MQTT broker to exchange messages with IoT platforms or other MQTT clients.  
- **Configurable Serial Protocol:** Supports different serial communication protocols via `config.ini`. Includes `raw_serial` and `companion_radio` handlers for MeshCore Companion Mode (Binary + framed USB protocol).  
- **Robust Connection Management:** Automatically attempts to reconnect if connections are lost.

### Enhanced Features
- **REST API:** Built-in HTTP API for monitoring bridge status, metrics, and health (optional, configurable)
- **Health Monitoring:** Real-time health status tracking for all bridge components
- **Metrics Collection:** Comprehensive statistics on messages, connections, and performance
- **Full-Screen Command Center:** Textual-based terminal UI with live bridge state, metrics, health, queue depth, event feed, and log tail
- **Bridge History:** Queue peaks and per-minute traffic charts aligned with connection events. Optional SQLite retention keeps history across restarts.
- **Verify Route:** Track a test message through the bridge and record reception on a separate destination radio.
- **Message Validation:** Automatic validation and sanitization of all messages
- **Rate Limiting:** Configurable per-window rate limiting to prevent message flooding
- **MQTT TLS/SSL Support:** Secure MQTT connections with TLS/SSL encryption
- **MeshCore Observer MQTT:** Accepts LetsMesh PACKET JSON from observer firmware and can publish Meshtastic text as hashed GRP_TXT packets
- **Comprehensive Logging:** Detailed logging with configurable log levels
- **Message Persistence:** Optional message logging to file for analysis and debugging  

---

## Installation & Usage

### Clone the Repository
    git clone https://github.com/AkitaEngineering/Akita-Meshtastic-Meshcore-Bridge.git
    cd Akita-Meshtastic-Meshcore-Bridge

### Set up Environment
    python3 -m venv venv
    source venv/bin/activate
    pip install -r requirements.txt

### Configure
Copy `examples/config.ini.example` to `config.ini` and edit it. On Linux, run `python3 -m serial.tools.list_ports -v` to identify your radios. Use the links under `/dev/serial/by-id/` when available so each setting stays tied to the same radio.

- **For MeshCore (Companion USB):**  
  Set `EXTERNAL_TRANSPORT = serial` and `SERIAL_PROTOCOL = companion_radio`.

  Optional companion settings in `config.ini`:
  - `COMPANION_HANDSHAKE_ENABLED = True` (send initial device query/app start)
  - `COMPANION_CONTACTS_POLL_S = 0` (poll contacts/adverts; 0 disables)
  - `COMPANION_DEBUG = False` (enable raw byte logging)
  - `SERIAL_AUTO_SWITCH = True` (auto-switch between `json_newline` and `raw_serial` on repeated decode failures)
  - `MESHTASTIC_CHANNEL_INDEX = 1` and `MESHCORE_CHANNEL_INDEX = 2` e.g. only bridge messages from Meshtastic channel index 1 to/from MeshCore channel index 2
  - Companion device info, self info, contact sync, and adverts are decoded into structured events and surfaced in the sync logs and the terminal command center log tail

- **For MQTT:**  
  Set `EXTERNAL_TRANSPORT = mqtt` and configure broker details. Optionally enable TLS/SSL for secure connections.

  MeshCore observer firmware (for example [observer.gessaman.com](https://observer.gessaman.com/)) publishes LetsMesh PACKET JSON on `meshcore/{IATA}/{device_id}/packets`. The bridge accepts that format on `MQTT_TOPIC_IN` (wildcards such as `meshcore/+/+/packets` work). Group-channel text is decrypted with the MeshCore Public key plus any extra keys you configure. Set `MQTT_PAYLOAD_FORMAT = observer` to publish Meshtastic text as hashed MeshCore GRP_TXT packets that MQTT clients understand. `mqtt.rx=true` on the observer uplinks RF to MQTT; it does not by itself TX AMMB JSON onto LoRa.

- **For REST API (Optional):**  
  Set `API_ENABLED = True` and configure `API_HOST` and `API_PORT` to enable the monitoring API. Set `API_TOKEN` if the API is reachable beyond localhost.


### Run (Sync or Async)

- **Preflight check (recommended before field use):**
  python run_bridge_tui.py --check

- **Show effective config without secrets:**
  python run_bridge_tui.py --print-config

- **Production / headless (recommended):**
  python run_bridge.py

- **Full-screen terminal command center:**
  python run_bridge_tui.py

- **Async wrapper (same production bridge, optional in-process API):**
  python run_bridge_async.py

The command center uses the same `config.ini` as the synchronous bridge and adds:
  - preflight diagnostics with actionable dependency, config, serial, MQTT, and API warnings
  - config selection via `--config /path/to/config.ini` or the `AMMB_CONFIG` environment variable
  - redacted config inspection with `--print-config`
  - live bridge state, queue depth, and connection visibility
  - the effective route, the last handoff in each direction, and the latest forwarding issue
  - a full-screen health and metrics dashboard
  - recent events and a scrolling log tail
  - `H` for History, `V` for Verify Route, and `N` for Last Heard. These views also open from the top of the dashboard.
  - runtime shortcuts `S` to start or stop, `R` to restart, `M` to reset metrics, `P` to pause logs, `C` to clear logs, and `Q` to quit
  - crash reports written to `ammb_tui_crash.log` if the dashboard hits an unhandled startup/runtime exception

![Command center for a serial MeshCore companion radio](docs/images/command-center.png)

![Command center for MeshCore observer MQTT](docs/images/command-center-mqtt.png)

![Bridge History showing queue peaks, per-minute traffic, and link events](docs/images/command-center-history.png)

These screenshots show the Command Center with sample traffic. A tall terminal shows more of the log tail and configuration panel. Set `HISTORY_DB_FILE` to retain bridge history and use `python3 run_bridge_tui.py --history 24` to export 24 hours without opening the radios. [Bridge History guide](docs/usage.md#bridge-history)

Use `run_bridge.py` under a process manager for unattended production. Use the command center when an operator is present. `run_bridge_async.py` runs the same bidirectional bridge and can host FastAPI in-process so `/api/*` sees live metrics.

Both `run_bridge.py` and `run_bridge_async.py` accept `--config` and honor `AMMB_CONFIG`.


### REST API Endpoints (if enabled)
Endpoints are available on the configured API host/port (default: http://127.0.0.1:8080):

- `GET /api/health` — Health status of all components
- `GET /api/metrics` — Detailed metrics and statistics
- `GET /api/status` — Combined health and metrics
- `GET /api/info` — Bridge information
- `POST /api/control` — Control actions (e.g., reset metrics)

Example:
  curl http://localhost:8080/api/health
  curl http://localhost:8080/api/metrics

---

## Documentation

- [Usage](docs/usage.md)
- [Configuration](docs/configuration.md)
- [Architecture](docs/architecture.md)
- [REST API](docs/api.md)
- [Development](docs/development.md)
- [Deployment](DEPLOYMENT.md)
- [Changelog](CHANGELOG.md)

## Project Website

The [AMMB project site](https://akitaengineering.github.io/Akita-Meshtastic-Meshcore-Bridge/) lives in `docs/`. It includes a bridge overview, command-center screenshots, and a quick start.

GitHub Pages publishes from the `/docs` folder on `main`. Preview it locally with `python -m http.server 8000 --directory docs`, then open `http://localhost:8000/`.

The site metadata and sitemap use the repository’s default GitHub Pages URL. If the site moves, update the URLs in `docs/index.html`, `docs/sitemap.xml`, `docs/robots.txt`, and `docs/llms.txt`. Crawlers read `robots.txt` from the hostname root. For the default project path, use the host’s root crawler rules and submit the project’s `sitemap.xml` by its full URL.

## Maintainer / Contact
This project is maintained by **Akita Engineering**.  

- **Website:** [www.akitaengineering.com](http://www.akitaengineering.com)  
- **Contact:** info@akitaengineering.com  

---

## License
This project is licensed under the **GNU General Public License v3.0**.  
(See the LICENSE file for the full license text.)
