# Usage Guide

**Last Updated: December 6, 2026**

This guide explains how to run and interact with the Akita Meshtastic Meshcore Bridge (AMMB).

## Prerequisites

Ensure you have completed the steps in the [Installation & Usage](../README.md#installation--usage) section of the main README, including:

1. Cloning the repository
2. Setting up a Python virtual environment (recommended)
3. Installing dependencies (`pip install -r requirements.txt`)
4. Creating and configuring your `config.ini` file

## Running the Bridge

1. **Navigate to the project root directory** in your terminal or command prompt (the directory containing `run_bridge.py`, `run_bridge_async.py`, and `run_bridge_tui.py`).

2. **Activate your virtual environment** (if you created one):
   `source venv/bin/activate`

3. **Choose the runtime mode that matches how you want to operate the bridge:**

  **Preflight check before starting hardware workflows:**
  ```bash
  python run_bridge_tui.py --check
  ```

  **Print the effective configuration without secrets:**
  ```bash
  python run_bridge_tui.py --print-config
  ```

  **Production / headless runtime:**
  ```bash
  python run_bridge.py
  ```

  **Full-screen terminal command center:**
  ```bash
  python run_bridge_tui.py
  ```

  **Async wrapper around the production bridge:**
  ```bash
  python run_bridge_async.py
  ```

### Which Mode Should I Use?

* Use `python run_bridge.py` for unattended production with a process manager.
* Use `python run_bridge_tui.py` when you want the full-screen dashboard with live metrics, health, controls, and log tail in one terminal window.
* Use `python run_bridge_async.py` when you want the same production bridge plus an in-process FastAPI server.

Before deploying or troubleshooting, use `python run_bridge_tui.py --check`.
It validates the config, checks required Python packages, warns about common serial/MQTT/API risks, and exits without opening hardware devices.

The command center accepts `--config /path/to/config.ini`. If `--config` is not provided, it looks for `AMMB_CONFIG`, then `./config.ini`, then the project-root `config.ini`.

## Expected Behavior

### Synchronous Runtime

Upon successful startup, you should see log messages similar to this in your console:

```
2026-12-06 10:00:00 - MainThread - INFO - config_handler - Configuration loaded successfully from config.ini
2026-12-06 10:00:00 - MainThread - INFO - utils - Logging level set to INFO
2026-12-06 10:00:00 - MainThread - INFO - bridge - Initializing network handlers...
2026-12-06 10:00:00 - MainThread - INFO - meshtastic_handler - Attempting connection to Meshtastic on /dev/ttyUSB0...
2026-12-06 10:00:01 - MainThread - INFO - meshtastic_handler - Connected to Meshtastic device. Node ID: !deadbeef
2026-12-06 10:00:01 - MainThread - INFO - meshtastic_handler - Meshtastic receive callback registered.
2026-12-06 10:00:01 - MainThread - INFO - meshcore_handler - Attempting connection to Serial device on /dev/ttyS0 at 9600 baud...
2026-12-06 10:00:01 - MainThread - INFO - meshcore_handler - Connected to Serial device on /dev/ttyS0
2026-12-06 10:00:01 - MainThread - INFO - bridge - Starting handler background tasks/threads...
2026-12-06 10:00:01 - MainThread - INFO - bridge - Bridge background tasks started. Running... (Press Ctrl+C to stop)
```

Notes:
* The bridge will attempt to connect to both the Meshtastic and external devices based on your `config.ini`
* If a connection fails initially (e.g., device not plugged in), it will log a warning or error and periodically retry in the background
* Once running, it will log messages received and sent on both networks (depending on your `LOG_LEVEL`)
* When using `SERIAL_PROTOCOL = companion_radio`, the logs also show structured MeshCore control events such as self info, device info, contact sync progress, and new adverts

### Full-Screen Terminal Command Center

When `python run_bridge_tui.py` starts successfully, the terminal is replaced with a full-screen dashboard instead of scrolling startup logs. The command center shows:

* Bridge state, uptime, and queue depth
* The effective route, each direction’s last successful handoff, and the latest forwarding issue
* Component health for Meshtastic and the external transport
* Message-flow metrics and connection counters
* A control surface for start, stop, restart, and metric reset actions
* A live event feed and log tail

Keyboard shortcuts inside the dashboard:

* `S`: Start or stop the bridge runtime
* `R`: Restart the bridge runtime
* `M`: Reset metrics
* `P`: Pause or resume the log tail
* `C`: Clear the in-app log buffer
* `H`: Open Bridge History
* `V`: Open Verify Route
* `N`: Open Last Heard
* `Q`: Quit the Command Center

You can also open History, Verify Route, and Last Heard from the top of the dashboard.

![Command center for a serial MeshCore companion radio](images/command-center.png)

![Command center for MeshCore observer MQTT](images/command-center-mqtt.png)

These pictures are the real Textual UI with sample bridge state. Use a tall terminal so the log tail and configuration panel stay on screen with the overview, health, and traffic panels.

If the command center hits an unhandled startup or runtime exception, the launcher prints an error and writes a crash report to `ammb_tui_crash.log` in the project root.

### Bridge History

Press `H` to see the last hour of queue peaks, traffic counts, and events on a shared timeline. Queue depth is sampled once per second. The traffic chart shows ingress, local handoffs, drops, channel filtering, and rate limits per minute. Dots mark zero activity and blanks mark gaps in sampling. A vertical line marks a link change. A diamond marks another event, such as an operator-confirmed receipt.

![Bridge History showing queue peaks, traffic, and the event timeline](images/command-center-history.png)

To keep history across restarts, set `HISTORY_DB_FILE` in the configuration. For a Linux service, use an absolute path in a directory writable by the service user, such as `/var/lib/ammb/ammb-history.sqlite3`. The bridge retains seven days by default. Inspect the last 24 hours on a headless host without opening the radio ports:

```sh
python3 run_bridge_tui.py --config /etc/ammb/config.ini --history 24
```

### Verify a Radio Route

With the bridge running in the Command Center, press `V` and choose **New test**. Verify Route supports a MeshCore companion serial connection or an MQTT observer route. For MQTT, the Meshtastic-to-MeshCore test also needs an MQTT-to-RF transmitter subscribed to the bridge output.

1. Use the indicated channel to send each test code as a channel message from a handheld on the source mesh.
2. Watch for the bridge to receive the code and hand it off. A serial write, radio submission, or MQTT publish acceptance records the handoff.
3. On a separate radio on the destination mesh, read the code from the received message. Enter that code in **Record receipt**. Repeat for the other direction.

The Command Center records each operator-confirmed receipt separately. A code can be confirmed during its five-minute test window. If reception is still unverified, the trace shows the last completed step and any reason the bridge skipped or delayed the message.

### Last Heard

Press `N` to see when AMMB last heard from nodes. The list shows separate ages for adverts and messages. Meshtastic observations come from node information broadcasts and text messages. MeshCore Companion USB supplies contacts, adverts, and contact messages with identifiable senders.

### Async Runtime

When `python run_bridge_async.py` starts successfully, it starts the same production bridge as `run_bridge.py` on a background thread. If `API_ENABLED = True`, it also starts FastAPI in the same process so `/api/*` reflects live health and metrics.

## Monitoring

### Console Logs (Sync and Async)

Keep an eye on the terminal where you ran `python run_bridge.py` or `python run_bridge_async.py`. This is the primary way to see what the bridge is doing, including:
* Received messages
* Sent messages
* Connection attempts
* Errors and warnings
* Metrics and statistics

### Full-Screen Command Center

If you are running `python run_bridge_tui.py`, the command center becomes the primary monitoring surface. Use it to watch:

* overall bridge status and uptime
* health and connection state for Meshtastic and the external transport
* queue depth and message counters
* recent warnings and errors in the event feed
* the live log tail without leaving the dashboard
* companion protocol metadata such as MeshCore identity, device capabilities, and contact/advert discovery when `companion_radio` is enabled

### Log Level

If you need more detailed information for troubleshooting:
1. Stop the bridge (`Ctrl+C` for sync and async, or `Q` / `Ctrl+C` for the command center)
2. Edit `config.ini`
3. Set `LOG_LEVEL = DEBUG`
4. Restart your chosen entrypoint
5. Remember to set it back to `INFO` or `WARNING` for normal operation to avoid excessive output

When using the command center, DEBUG logs appear in the in-app log tail rather than in plain terminal output.

### REST API Monitoring

If the REST API is enabled (`API_ENABLED = True` in `config.ini`), you can monitor the bridge programmatically:

**Health Status:**
```bash
curl http://localhost:8080/api/health
```

**Metrics:**
```bash
curl http://localhost:8080/api/metrics
```

**Combined Status:**
```bash
curl http://localhost:8080/api/status
```

**Bridge Information:**
```bash
curl http://localhost:8080/api/info
```

**Reset Metrics:**
```bash
curl -X POST http://localhost:8080/api/control \
  -H "Content-Type: application/json" \
  -d '{"action": "reset_metrics"}'
```

The API returns JSON data that can be parsed by monitoring tools, scripts, or dashboards.

## Stopping the Bridge

Use the shutdown method that matches the runtime you started:

* **Synchronous and async runtimes:** Press `Ctrl+C` in the terminal where the bridge is running.
* **Command center:** Press `Q` to exit the dashboard, or press `Ctrl+C` if you need to interrupt it from the terminal.

The bridge will then:
1. Detect the shutdown signal
2. Stop all handler threads
3. Close all connections
4. Stop the API server (if enabled)
5. Stop health monitoring
6. Log shutdown messages

The shutdown sequence is designed to be graceful, ensuring all resources are properly cleaned up.

## Message Format

### Meshtastic to External

Messages from Meshtastic are translated to the following format:

```json
{
  "type": "meshtastic_message",
  "sender_meshtastic_id": "!deadbeef",
  "portnum": "TEXT_MESSAGE_APP",
  "payload": "Hello from Meshtastic",
  "timestamp_rx": 1704067200.0,
  "rx_rssi": -85,
  "rx_snr": 5.2,
  "channel_index": 0
}
```

For position messages:
```json
{
  "type": "meshtastic_position",
  "sender_meshtastic_id": "!deadbeef",
  "portnum": "POSITION_APP",
  "payload": {
    "latitude": 37.7749,
    "longitude": -122.4194,
    "altitude": 100,
    "timestamp_gps": 1704067200
  },
  "timestamp_rx": 1704067200.0
}
```

### External to Meshtastic

Messages from external systems should be in the following format:

**For Serial (JSON protocol):**
```json
{
  "destination_meshtastic_id": "^all",
  "payload": "Hello from external system",
  "channel_index": 0,
  "want_ack": false
}
```

**For MQTT (AMMB JSON, `MQTT_PAYLOAD_FORMAT = json`):**
```json
{
  "destination_meshtastic_id": "^all",
  "payload": "Hello from MQTT",
  "channel_index": 0,
  "want_ack": false
}
```

**For MQTT (MeshCore observer firmware):**

Observer firmware publishes LetsMesh-style packets on `meshcore/{IATA}/{device_id}/packets`, not AMMB JSON. The bridge accepts those frames automatically. Group text (`packet_type` 5) is decrypted with the MeshCore Public channel key plus any keys in `MESHCORE_CHANNEL_KEY` / `MESHCORE_CHANNEL_KEYS`, then forwarded to Meshtastic. Status, neighbors, advertisements, and encrypted direct messages are ignored rather than rejected as invalid.

To publish Meshtastic text in the same PACKET JSON that MeshCore MQTT clients expect, set `MQTT_PAYLOAD_FORMAT = observer`. The outbound frame is a flood GRP_TXT packet with a MeshCore packet hash.

Example observer packet (inbound from firmware):

```json
{
  "type": "PACKET",
  "direction": "rx",
  "packet_type": "5",
  "route": "F",
  "raw": "1502DCD1...",
  "hash": "1D342605534E2CB3",
  "origin": "Meshcore Repeater obs",
  "origin_id": "4FEF19D1..."
}
```

`mqtt.rx=true` on observer firmware uplinks RF packets to MQTT. It does not make the observer transmit arbitrary AMMB JSON onto LoRa. Meshtastic-to-MeshCore RF still uses serial `companion_radio` (or firmware that injects MQTT PACKET JSON onto the radio).

**Destination Options:**
* `^all` or `^broadcast`: Broadcast to all nodes
* `!aabbccdd`: Send to specific node ID (hexadecimal)

## Troubleshooting Common Issues

### Connection Issues

**Error: `Error connecting to Meshtastic device: [Errno 2] No such file or directory: '/dev/ttyUSB0'`**

* **Cause:** The specified `MESHTASTIC_SERIAL_PORT` in `config.ini` is incorrect, or the device is not connected/detected by the OS.
* **Solution:**
  * Run `python3 -m serial.tools.list_ports -v` and check `/dev/serial/by-id/` for stable Linux device links
  * Ensure the device is plugged in and drivers are installed
  * On Linux, check the serial device group with `stat -Lc '%G' /dev/ttyACM0`, using your radio's device path. Add your user to the reported serial group. FreeBSD and OpenBSD use the `dialer` group and callout devices such as `/dev/cuaU0`. On NetBSD use `/dev/dtyU0` for the first USB serial device and grant `dialer` access. [NetBSD deployment instructions](../DEPLOYMENT.md#netbsd)
  * On a Raspberry Pi, USB radios are `/dev/ttyACM*` or `/dev/ttyUSB*`. The GPIO header is `/dev/serial0` on Pi 3 and Pi 4, and `/dev/ttyAMA0` on Pi 5. See [DEPLOYMENT.md](../DEPLOYMENT.md) for the `config.txt` lines

**Error: `Error connecting to Serial device: [Errno 2] No such file or directory: '/dev/ttyS0'`**

* **Cause:** The specified `SERIAL_PORT` in `config.ini` is incorrect, or the device is not connected/detected.
* **Solution:**
  * Check the Linux device path with `python3 -m serial.tools.list_ports -v` or `ls -l /dev/serial/by-id/`
  * Ensure the device is plugged in and drivers are installed
  * Check permissions

**Error: `serial.SerialException: Could not configure port: (5, 'Input/output error')`**

* **Cause:** The user running the script doesn't have permission to access the serial port.
* **Solution:** Add your user to the serial group and start a new login. On Linux the device group is commonly `dialout` or `uucp`. FreeBSD: add the user to `dialer` and allow that group to open `cuaU*` and `cuau*` in `devfs.rules`. On OpenBSD, add the user to `dialer`. On NetBSD, add the user to `dialer` and grant the group read/write access to the configured `/dev/dty*` node.

### Message Issues

**No messages received from external device / Gibberish received**

* **Cause 1:** Incorrect `SERIAL_BAUD_RATE` in `config.ini`. It must match the device's setting exactly.
* **Cause 2:** Incorrect `SERIAL_PROTOCOL` selected, or the device is not sending data in the expected format.
* **Cause 3:** Wiring issue between the computer and the device.
* **Solution:**
  * Verify baud rate matches device setting
  * Verify the protocol setting matches the actual data format
  * Check physical connections
  * Use a serial terminal program to test communication directly

**Messages dropped (`Queue is full` warnings)**

* **Cause:** Messages are arriving faster than they can be sent out on the other network, or the destination network/device is unresponsive.
* **Solution:**
  * Investigate potential bottlenecks on the destination network
  * Consider increasing `MESSAGE_QUEUE_SIZE` in `config.ini` if temporary bursts are expected
  * Check if rate limiting is too restrictive
  * Note: This won't solve underlying rate issues, only provides temporary buffering

**JSONDecodeError / UnicodeDecodeError**

* **Cause:** The bridge received data that was not valid JSON (when using `json_newline` protocol) or not valid UTF-8 text.
* **Solution:**
  * Ensure the device is sending correctly formatted, UTF-8 encoded JSON strings, terminated by a newline
  * Check the log messages for clues about the invalid data
  * Verify the protocol setting matches the actual data format

**Rate limit exceeded warnings**

* **Cause:** Too many messages are being sent in a short time period.
* **Solution:**
  * This is a protective feature to prevent message flooding
  * Review your message sending rate
  * The default limit is 60 messages per minute per source
  * Rate limit violations are tracked in metrics

### Validation Errors

**Invalid message rejected warnings**

* **Cause:** A message failed validation (invalid format, missing fields, etc.)
* **Solution:**
  * Check the error message in the logs for specific validation failures
  * Ensure messages match the expected format (see Message Format section)
  * Verify node IDs are in the correct format (`!aabbccdd` or `^all`)
  * If you are subscribed to `meshcore/{IATA}/{id}/packets`, observer PACKET JSON is accepted automatically. A `Missing 'payload' or 'payload_json'` warning means the JSON is neither AMMB format nor a recognized observer packet. Status topics (`.../status`) are ignored on purpose.

**Observer group text never reaches Meshtastic**

* **Cause:** The GRP_TXT packet is encrypted with a channel key the bridge does not have.
* **Solution:**
  * Public channel traffic decrypts with the default Public key
  * For private or `#hashtag` rooms, set `MESHCORE_CHANNEL_KEY` or `MESHCORE_CHANNEL_KEYS`
  * Encrypted direct messages (`packet_type` 2) cannot be decrypted by a passive observer and are not bridged

### API Issues

**API server not starting**

* **Cause:** Port may be in use, or configuration error.
* **Solution:**
  * Check if another process is using the API port
  * Verify `API_ENABLED = True` in `config.ini`
  * Check `API_HOST` and `API_PORT` settings
  * Review error messages in logs

**Cannot connect to API**

* **Cause:** Firewall blocking, wrong host/port, or API not enabled.
* **Solution:**
  * Verify API is enabled in configuration
  * Check firewall settings
  * Verify host and port settings
  * Try connecting from localhost first

### Terminal UI Issues

**ERROR: Missing required libraries - ...**

* **Cause:** The active Python environment does not contain one or more runtime dependencies required by the command center.
* **Solution:**
  * Activate the same virtual environment you plan to use for AMMB
  * Run `pip install -r requirements.txt`
  * Relaunch `python run_bridge_tui.py`

**Command center exits immediately**

* **Cause:** Invalid configuration, missing runtime dependencies, or an unhandled startup/runtime exception.
* **Solution:**
  * Review the terminal output from `python run_bridge_tui.py`
  * Inspect `ammb_tui_crash.log` in the project root if it was created
  * Confirm `config.ini` is valid and all required hardware or broker settings are present
  * Re-run with `LOG_LEVEL = DEBUG` for more detailed log output in the dashboard

### MQTT Issues

**MQTT connection failed**

* **Cause:** Broker unreachable, wrong credentials, or network issues.
* **Solution:**
  * Verify broker address and port
  * Check username and password (if required)
  * Test broker connectivity with another MQTT client
  * Check firewall settings

**MQTT TLS errors**

* **Cause:** Certificate issues or TLS configuration problems.
* **Solution:**
  * Verify certificate file path (if using custom CA)
  * Check TLS settings in configuration
  * Review TLS error messages in logs
  * Consider using `MQTT_TLS_INSECURE = True` for testing only (not recommended for production)

## Performance Tips

1. **Queue Size:** Increase `MESSAGE_QUEUE_SIZE` if you experience frequent message drops during bursts
2. **Log Level:** Use `INFO` or `WARNING` in production to reduce logging overhead
3. **API:** Disable API if not needed to reduce resource usage
4. **Rate Limiting:** Adjust rate limits based on your actual message volume
5. **Serial Baud Rate:** Use higher baud rates (115200) if your device supports it for better throughput

## Getting Help

If you encounter issues not covered in this guide:

1. Check the logs with `LOG_LEVEL = DEBUG` for detailed information
2. Review the API metrics and health status
3. Consult the architecture documentation (`architecture.md`)
4. Check the configuration documentation (`configuration.md`)
5. Review the development guide (`development.md`)
6. If the command center crashed, include `ammb_tui_crash.log` when reporting the issue
