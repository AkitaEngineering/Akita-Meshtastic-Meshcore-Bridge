# Configuration Guide

**Last Updated: December 6, 2026**

The Akita Meshtastic Meshcore Bridge (AMMB) uses a configuration file named `config.ini` located in the project's root directory. Copy `examples/config.ini.example` to `config.ini` and modify it according to your setup.

All settings are placed under the `[DEFAULT]` section.

## Configuration Sections

### Meshtastic Settings

* **`MESHTASTIC_SERIAL_PORT`**
    * **Description:** The serial port where your Meshtastic device is connected.
    * **Example Linux:** `/dev/ttyUSB0`, `/dev/ttyACM0`
    * **Example FreeBSD and OpenBSD:** `/dev/cuaU0` for the first USB serial device. FreeBSD on-board UARTs use `/dev/cuau0`. Use the callout node (`cua`), which does not wait for carrier.
    * On NetBSD, use `/dev/dtyU0` for the first USB serial callout device. On amd64, `com0` uses `/dev/dty00`.
    * **Finding the port:**
        * On Linux, run `python3 -m serial.tools.list_ports -v`. Check `/dev/serial/by-id/` for links that stay tied to the same radio.
    * **Required:** No. Set this to bridge a Meshtastic radio. A missing or blank value skips the Meshtastic handler, and that radio is omitted from health.
    * **Example:** `/dev/ttyACM0` in `examples/config.ini.example`

### External Transport Selection

* **`EXTERNAL_TRANSPORT`**
    * **Description:** Selects the transport method for the external system connection.
    * **Supported Values:**
        * `serial`: Connect via serial port (for devices like MeshCore)
        * `mqtt`: Connect via MQTT broker
    * **Required:** Yes
    * **Default:** `serial`

### Serial Transport Settings

These settings are only used when `EXTERNAL_TRANSPORT = serial`.

* **`SERIAL_PORT`**
    * **Description:** The serial port where your external device (e.g., MeshCore) is connected.
    * **Example Linux:** `/dev/ttyACM1` or `/dev/ttyUSB1` for USB serial, `/dev/ttyS0` for a built-in UART
    * **Example Raspberry Pi 3 and Pi 4:** `/dev/serial0` for the 40-pin GPIO header. `/dev/ttyAMA0` is often the Bluetooth UART until `dtoverlay=disable-bt` is set.
    * **Example Raspberry Pi 5:** `/dev/ttyAMA0` for the 40-pin GPIO header after `dtparam=uart0=on`. `/dev/serial0` is the debug connector on this model.
    * **Example FreeBSD and OpenBSD:** `/dev/cuaU0`. FreeBSD on-board UARTs use `/dev/cuau0`.
    * On NetBSD, use `/dev/dtyU1` for a second USB serial device, or `/dev/dty00` for `com0` on amd64.
    * **Required:** Yes (when using serial transport)
    * **Default:** `/dev/ttyS0`

* **`SERIAL_BAUD_RATE`**
    * **Description:** The baud rate (speed) for serial communication. This must exactly match the device's baud rate setting.
    * **Common Values:** `9600`, `19200`, `38400`, `57600`, `115200`
    * **Required:** Yes (when using serial transport)
    * **Default:** `9600`

* **`SERIAL_PROTOCOL`**
    * **Description:** Specifies how messages are formatted over the serial connection.
    * **Supported Values:**
        * `json_newline`: Messages are newline-terminated UTF-8 JSON strings (default for structured data)
          The bridge caps each input line at 64 KiB.
        * `raw_serial`: Raw binary/text bytes forwarded as hex (useful for low-level passthrough or diagnostics)
        * `companion_radio`: MeshCore Companion USB framing protocol with structured decoding for message, contact, self-info, device-info, and advert frames
    * **Required:** Yes (when using serial transport)
    * **Default:** `json_newline`

* **`SERIAL_AUTO_SWITCH`**
    * **Description:** Automatically switches between `json_newline` and `raw_serial` after repeated decode failures.
    * **Values:** `True`, `False`
    * **Required:** No
    * **Default:** `True`

### MeshCore Companion Settings

These settings only apply when `EXTERNAL_TRANSPORT = serial` and `SERIAL_PROTOCOL = companion_radio`.

* **`COMPANION_HANDSHAKE_ENABLED`**
    * **Description:** Send MeshCore companion startup commands after the serial port opens so the bridge can query device capabilities and begin message polling.
    * **Values:** `True`, `False`
    * **Required:** No
    * **Default:** `True`

* **`COMPANION_CONTACTS_POLL_S`**
    * **Description:** Periodically request the MeshCore contact book to surface adverts and contact metadata in the bridge logs and dashboard log tail. Set to `0` to disable polling.
    * **Range:** `0` and above (seconds)
    * **Required:** No
    * **Default:** `0`

* **`COMPANION_DEBUG`**
    * **Description:** Enable verbose raw companion frame logging for troubleshooting USB framing and decode problems.
    * **Values:** `True`, `False`
    * **Required:** No
    * **Default:** `False`

### MQTT Transport Settings

These settings are only used when `EXTERNAL_TRANSPORT = mqtt`.

* **`MQTT_BROKER`**
    * **Description:** Address (hostname or IP) of the MQTT broker.
    * **Example:** `localhost`, `192.168.1.100`, `mqtt.example.com`
    * **Required:** Yes (when using MQTT transport)
    * **Default:** `localhost`

* **`MQTT_PORT`**
    * **Description:** Port number for the MQTT broker.
    * **Common Values:** `1883` (unencrypted), `8883` (TLS/SSL)
    * **Required:** Yes (when using MQTT transport)
    * **Default:** `1883`

* **`MQTT_TOPIC_IN`**
    * **Description:** MQTT topic the bridge subscribes to, receiving messages destined for Meshtastic.
    * **Example:** `ammb/to_meshtastic`
    * **Required:** Yes (when using MQTT transport)
    * **Default:** `ammb/to_meshtastic`

* **`MQTT_TOPIC_OUT`**
    * **Description:** MQTT topic the bridge publishes messages to, originating from Meshtastic.
    * **Example:** `ammb/from_meshtastic`
    * **Required:** Yes (when using MQTT transport)
    * **Default:** `ammb/from_meshtastic`

* **`MQTT_USERNAME`**
    * **Description:** Username for MQTT broker authentication. Leave blank for no authentication.
    * **Required:** No
    * **Default:** (empty)

* **`MQTT_PASSWORD`**
    * **Description:** Password for MQTT broker authentication. Leave blank if no authentication.
    * **Required:** No
    * **Default:** (empty)

* **`MQTT_CLIENT_ID`**
    * **Description:** Client ID for this bridge instance. Should be unique if multiple bridges connect to the same broker.
    * **Required:** No
    * **Default:** `ammb_bridge_client`

* **`MQTT_QOS`**
    * **Description:** MQTT Quality of Service level for publishing and subscribing.
    * **Supported Values:**
        * `0`: At most once (fire and forget)
        * `1`: At least once (acknowledgement required)
        * `2`: Exactly once (more complex handshake)
    * **Required:** No
    * **Default:** `0`

* **`MQTT_RETAIN_OUT`**
    * **Description:** MQTT retain flag for outgoing messages.
    * **Values:**
        * `True`: Broker keeps last message for new subscribers
        * `False`: Messages are transient
    * **Required:** No
    * **Default:** `False`

* **`MQTT_TLS_ENABLED`**
    * **Description:** Enable TLS/SSL for MQTT connections.
    * **Values:** `True`, `False`
    * **Required:** No
    * **Default:** `False`

* **`MQTT_TLS_CA_CERTS`**
    * **Description:** Path to CA certificate file for TLS verification. Leave blank to use system default.
    * **Example:** `/path/to/ca-cert.pem`
    * **Required:** No
    * **Default:** (empty)

* **`MQTT_TLS_INSECURE`**
    * **Description:** Allow insecure TLS connections (disables certificate verification). Not recommended for production.
    * **Values:** `True`, `False`
    * **Required:** No
    * **Default:** `False`

* **`MQTT_PAYLOAD_FORMAT`**
    * **Description:** Format used when publishing Meshtastic traffic to `MQTT_TOPIC_OUT`. Inbound MQTT always accepts both AMMB JSON and MeshCore observer PACKET JSON.
    * **Supported Values:**
        * `json`: Publish AMMB JSON (`type`, `payload`, `sender_meshtastic_id`, ...)
        * `observer`: Publish LetsMesh/observer PACKET JSON (encrypted MeshCore flood GRP_TXT with packet hash)
    * **Required:** No
    * **Default:** `json`

* **`MESHCORE_CHANNEL_KEY`**
    * **Description:** Primary MeshCore channel secret used to decrypt inbound observer group text and to encrypt outbound observer packets. 16-byte hex, or a `#hashtag` room name.
    * **Required:** No
    * **Default:** MeshCore Public channel key (`8b3387e9c5cdea6ac9e5edbaa115cd72`) when `MESHCORE_INCLUDE_PUBLIC = True`

* **`MESHCORE_CHANNEL_KEYS`**
    * **Description:** Extra channel secrets, comma-separated. Each entry is 16-byte hex, `name=hex`, or `#room`.
    * **Example:** `#bot,private=ff2b7d74e8d20f71505bda9ea8d59a1c`
    * **Required:** No
    * **Default:** (empty)

* **`MESHCORE_INCLUDE_PUBLIC`**
    * **Description:** Always include the well-known MeshCore Public channel key when decrypting observer group text.
    * **Values:** `True`, `False`
    * **Required:** No
    * **Default:** `True`

* **`MQTT_ORIGIN_NAME`**
    * **Description:** `origin` field written into outbound observer PACKET JSON. Also used to skip echo of the bridge's own packets when `MQTT_TOPIC_IN` and `MQTT_TOPIC_OUT` overlap.
    * **Required:** No
    * **Default:** `EXTERNAL_NETWORK_ID`

* **`MQTT_ORIGIN_ID`**
    * **Description:** `origin_id` field written into outbound observer PACKET JSON (typically a 64-character hex public key). When set, inbound packets with the same `origin_id` are ignored.
    * **Required:** No
    * **Default:** (empty)

### API Settings

* **`API_ENABLED`**
    * **Description:** Enable the REST API server for monitoring and control.
    * **Values:** `True`, `False`
    * **Required:** No
    * **Default:** `False`

* **`API_HOST`**
    * **Description:** Host address for the API server.
    * **Example:** `127.0.0.1` (localhost only), `0.0.0.0` (all interfaces)
    * **Required:** No
    * **Default:** `127.0.0.1`

* **`API_PORT`**
    * **Description:** Port number for the API server.
    * **Range:** 1-65535
    * **Required:** No
    * **Default:** `8080`

* **`API_TOKEN`**
    * **Description:** Shared secret for the REST API. When set, all endpoints require `Authorization: Bearer <token>` or `X-API-Token`.
    * **Required:** Yes when `API_HOST` is `0.0.0.0` or `::`
    * **Default:** (empty)

### Rate Limiting

* **`RATE_LIMIT_MAX_MESSAGES`**
    * **Description:** Maximum forwarded messages allowed per window for each handler.
    * **Required:** No
    * **Default:** `60`

* **`RATE_LIMIT_WINDOW_S`**
    * **Description:** Rate-limit window in seconds.
    * **Required:** No
    * **Default:** `60`

### Message Persistence

* **`MESSAGE_LOG_FILE`**
    * **Description:** Path to a JSONL file that records forwarded messages. Leave blank to disable.
    * **Required:** No
    * **Default:** (empty)

* **`MESSAGE_LOG_MAX_MB`**
    * **Description:** Rotate the message log after this many megabytes.
    * **Required:** No
    * **Default:** `10`

* **`MESSAGE_LOG_MAX_BACKUPS`**
    * **Description:** Number of rotated message-log backups to keep.
    * **Required:** No
    * **Default:** `5`

### Bridge History

The Command Center shows the last hour of sampled queue peaks, per-minute counts, and operational events. History stores aggregate counts and event descriptions. It excludes message text and verification codes.

* **`HISTORY_DB_FILE`**
    * **Description:** Optional SQLite file for keeping bridge history across restarts. Paths are relative to the configuration file unless given as absolute paths. Set this to a path writable by the bridge user for unattended operation.
    * **Default:** (empty, one hour in memory)
* **`HISTORY_RETENTION_HOURS`**
    * **Description:** Number of hours to keep on disk when history persistence is enabled.
    * **Default:** `168` (seven days)

### Meshtastic Reconnect

* **`MESHTASTIC_RETRY_ON_BOOT`**
    * **Description:** Keep the bridge running and retry if the Meshtastic radio is missing at startup.
    * **Values:** `True`, `False`
    * **Required:** No
    * **Default:** `True`

* **`MESHTASTIC_RETRY_DELAY_S`**
    * **Description:** Seconds to wait between Meshtastic reconnect attempts.
    * **Required:** No
    * **Default:** `10`

### Bridge Settings

* **`EXTERNAL_NETWORK_ID`**
    * **Description:** Conceptual identifier for the external network. Used primarily for logging.
    * **Required:** No
    * **Default:** `default_external_net`

* **`BRIDGE_NODE_ID`**
    * **Description:** Identifier for the bridge node on the Meshtastic network. Used to prevent message loops.
    * **Format:** Recommended to use Meshtastic node ID format (e.g., `!a1b2c3d4`)
    * **Finding your ID:** Use `meshtastic --info` when connected to your device.
    * **Required:** No
    * **Default:** `!ammb_bridge`

* **`MESSAGE_QUEUE_SIZE`**
    * **Description:** Maximum number of messages in each internal queue. Messages are dropped if queue is full.
    * **Range:** 1 and above
    * **Required:** No
    * **Default:** `100`

### Channel Settings
* **`MESHTASTIC_CHANNEL_INDEX`**
    * **Description:** Specify the Meshtastic channel index to bridge messages to/from.
    * **Range:** 0 to 7
    * **Required:** No (see note below)
    * **Default:** `None`

* **`MESHCORE_CHANNEL_INDEX`**
    * **Description:** Specify the MeshCore channel index to bridge messages to/from.
    * **Range:** 0 to 7
    * **Required:** No (see note below)
    * **Default:** `None`

> [!NOTE]
> Serial channel mapping runs only when both indexes are set. MeshCore traffic on `MESHCORE_CHANNEL_INDEX` is forwarded onto `MESHTASTIC_CHANNEL_INDEX`, and Meshtastic traffic on that index is forwarded onto the MeshCore index. Other channels are not queued on the serial path. If only one index is set, serial mapping does not run and the log says channel filtering is disabled. Values outside 0–7 are ignored.
>
> MQTT observer delivery uses `MESHTASTIC_CHANNEL_INDEX` on its own as the Meshtastic destination channel when that value is set. `MESHCORE_CHANNEL_INDEX` is not required for MQTT.

### Logging Settings

* **`LOG_LEVEL`**
    * **Description:** Minimum severity level for console logging.
    * **Supported Values (least to most verbose):**
        * `CRITICAL`: Only critical errors
        * `ERROR`: Errors and above
        * `WARNING`: Warnings and above
        * `INFO`: General information and above (recommended)
        * `DEBUG`: All messages including detailed debugging
    * **Required:** No
    * **Default:** `INFO`

## Configuration File Format

The configuration file uses INI format:

```ini
[DEFAULT]
MESHTASTIC_SERIAL_PORT = /dev/ttyUSB0
EXTERNAL_TRANSPORT = serial
SERIAL_PORT = /dev/ttyS0
SERIAL_BAUD_RATE = 9600
SERIAL_PROTOCOL = json_newline
LOG_LEVEL = INFO
```

## Configuration Validation

The configuration handler validates all settings at startup:

- Required fields are checked
- Numeric values are validated (ranges, types)
- Enum values are checked against allowed options
- Port numbers are validated (1-65535)
- Boolean values are parsed correctly

If validation fails, the bridge will not start and will log the specific error.

## Environment-Specific Configuration

For different environments (development, production), you can:

1. Use different `config.ini` files
2. Use environment variables (requires code modification)
3. Use configuration management tools

## Security Considerations

- **Do not commit live config:** `config.ini` is gitignored because it can contain `MQTT_PASSWORD`, `API_TOKEN`, and TLS certificate paths. Copy `examples/config.ini.example` (or the MQTT/serial local examples) and keep secrets out of git.
- **MQTT Passwords**: Store securely, consider using environment variables for sensitive data
- **TLS Certificates**: Use proper certificate paths and avoid insecure mode in production. Certificate and key files (`*.pem`, `*.key`, `*.crt`) are gitignored.
- **API Access**: Restrict API host to localhost (127.0.0.1), set `API_TOKEN`, and use a reverse proxy if remote access is required
- **Message logs**: `MESSAGE_LOG_FILE` JSONL output and `ammb_tui_crash.log` are gitignored so payloads are not uploaded.
- The service user needs access to the serial device node. On Linux, check the device group with `stat -Lc '%G' /dev/ttyACM0`, using the configured device path. On FreeBSD and OpenBSD it is the `dialer` group, and the port should be a callout device (`/dev/cuaU*` or, on FreeBSD UARTs, `/dev/cuau*`). On NetBSD give `dialer` read/write access to the `/dev/dty*` callout nodes you use. [NetBSD deployment instructions](../DEPLOYMENT.md#netbsd)

## Troubleshooting Configuration

Common configuration issues:

1. **Invalid port names**: Verify port exists and is accessible
2. **Wrong baud rate**: Must match device setting exactly
3. **Missing required fields**: Check error messages for specific missing fields
4. **Invalid enum values**: Check allowed values in this documentation
5. **Port conflicts**: Ensure API port is not already in use

See `docs/usage.md` for more troubleshooting guidance.