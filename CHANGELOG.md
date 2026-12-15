# Changelog - Major Enhancements

**Last Updated: December 14, 2026**

## Unreleased

### December 14, 2026
- Added Bridge History to the Command Center with queue peaks, per-minute traffic, link and routing events, and operator-confirmed receipts. Optional SQLite retention survives bridge restarts and supports headless JSON export.
- Added the effective route and forwarding outcomes to the dashboard, plus Last Heard and the two-way Verify Route workflow.

### December 7, 2026
- Added NetBSD deployment support, including an rc.d service in the wheel and preflight hints for `/dev/dtyU*`, `/dev/dty00`, and `dialer` permissions.

### December 6, 2026
- Added FreeBSD and OpenBSD service scripts, serial device names, and preflight hints. The callout devices are `/dev/cuaU*` on both, plus `/dev/cuau*` for FreeBSD UARTs. The serial group is `dialer`.
- Added Raspberry Pi 3, Pi 4, and Pi 5 serial guidance. Pi 3 and Pi 4 use `/dev/serial0` on the GPIO header. Pi 5 uses `/dev/ttyAMA0` there; `/dev/serial0` stays on the debug connector. Preflight warns when the configured node is the mini UART or the Pi 5 debug UART.
- Fatal startup errors now produce a failing exit status in both headless commands. Service managers can detect the failure, and shutdown waits for startup to release its resources.
- Fixed the FreeBSD service supervisor's permissions and included both BSD scripts and the Raspberry Pi example in the wheel.
- Preflight checks the Meshtastic serial port with both external transports. The legacy async MQTT handler now initializes TLS through the MQTT client's SSL context.
- The package and API share one version value. CI checks the installed wheel and verifies that each release tag matches its version.

### November 30, 2026
These commits are on `main` after tag `v2.3.0`.
- Updated the README and operator docs for 2.3.0, including command center screenshots.
- Kept the command center start, stop, restart, and reset buttons inside the control panel.
- Wrapped the control-panel shortcut hint on binding boundaries.

## Version 2.3.0 - Observer MQTT and release hardening (November 30, 2026)

Released November 30, 2026. Package, API `/api/info`, and `ammb.__version__` report `2.3.0`.

### MeshCore observer MQTT (September 13, 2026)
- **Accept observer PACKET JSON on MQTT.** MeshCore observer firmware publishes LetsMesh-style frames (`type=PACKET`, `raw` hex, `packet_type`) on `meshcore/{IATA}/{device}/packets`. Those frames no longer fail validation with `Missing 'payload' or 'payload_json'`. Decryptable group text (`packet_type` 5) is forwarded to Meshtastic. Status, neighbors, adverts, and encrypted direct messages are ignored.
- **Optional observer outbound format.** `MQTT_PAYLOAD_FORMAT = observer` publishes Meshtastic text as hashed MeshCore flood GRP_TXT packets so MQTT clients that speak the observer schema can consume bridged traffic.
- **Channel keys.** Default Public channel key is included. Extra secrets and `#hashtag` rooms are configured with `MESHCORE_CHANNEL_KEY` / `MESHCORE_CHANNEL_KEYS`.

### Reliability fixes (September 9 and November 30, 2026)
- Keep a quiet but connected link healthy. Workers refresh a heartbeat while the radio or broker is up, so `/api/health` no longer flips to degraded after a minute without traffic. A Meshtastic port that is left blank is not registered as a component.
- Rebind the REST API after a restart. `SO_REUSEADDR` is applied before the listening socket binds, so a command-center restart or a fast process restart can take the same port while old clients are in `TIME_WAIT`.
- Preserve Meshtastic node IDs whose high bit is set. Those values stay eight hex digits, so loopback detection and forwarded names still match.
- Retry a message when the Meshtastic, MQTT, or serial link drops during send instead of discarding it.
- Close the serial port after a write error without deadlocking the sender. The close path takes the same lock the sender was already holding.
- Remember a MeshCore observer packet hash only after the text is queued. A full Meshtastic queue no longer makes a later MQTT redelivery look like a duplicate.
- Finish message-log queue accounting when a write fails.
- Default omitted Meshtastic channels to channel 0 and preserve eight-digit node IDs for forwarding and loopback detection.
- Reconnect after Meshtastic connection-loss events and ignore events from unrelated interfaces.
- Retry failed MQTT client setup, report live MQTT connection status in both APIs, and count rejected publishes as failures.
- Stop bridge workers after API startup/runtime failures and wake health monitoring promptly during shutdown and restart.
- Preserve private permissions after message-log rotation and finish queue accounting when draining logs.
- Handle non-ASCII API tokens and invalid UTF-8 control requests without server errors; declare the HTTP test-client dependency.

### Maintenance shipped in this tag
- **August 25, 2026:** Hardened `.gitignore` so live `config.ini`, `.env` files, TLS keys, message logs, crash dumps, editor workspaces, and personal local directories cannot be committed. Example configs under `examples/` remain tracked.
- **August 23, 2026:** Hardened production packaging, the systemd unit, CI, and the API entry points.

## Version 2.2.0 - Production Hardening (August 17, 2026)

### Fixes
- **Async runtime now forwards traffic.** `run_bridge_async.py` runs the same production `Bridge` as the sync entry point instead of only logging inbound events.
- **Async API shares process state.** FastAPI now starts in-process so health and metrics match the running bridge.
- **Meshtastic retry on boot.** A missing radio no longer aborts startup by default; the sender thread reconnects until the device appears.
- **Message persistence is wired.** `MESSAGE_LOG_FILE` now records forwarded messages in JSONL form.
- **Rate limits are configurable.** `RATE_LIMIT_MAX_MESSAGES` and `RATE_LIMIT_WINDOW_S` feed every handler.
- **API authentication.** Optional `API_TOKEN` is required on all API endpoints when set. Preflight errors if the API is bound to all interfaces without a token.
- **Canonical version.** Package, API `/api/info`, and `ammb.__version__` all report `2.2.0`.
- **CI enforces project quality gates.** flake8 and mypy now fail the build; tests run on Python 3.10-3.12.
- **Fixed `/api/metrics` deadlock.** `ConnectionStats.to_dict()` re-entered a non-reentrant lock, so metrics and status endpoints could hang forever.

### Packaging
- Added `packaging/ammb.service` for systemd deployments.
- `run_bridge.py` and `run_bridge_async.py` accept `--config` and `AMMB_CONFIG`.
- Removed scratch `tmp_*` files from the repository.

## Version 2.1.1 - Companion metadata (May 19, 2026)

The package version became `2.1.1` on May 19, 2026. Later commits stayed on that version until 2.2.0.

- **May 15, 2026:** Added `channel_index` to external messages, prepended Meshtastic sender IDs on text bridged to MeshCore, and taught the companion decoder to accept contact packets without triggering protocol auto-switch.
- **May 19, 2026:** Structured companion contact, self-info, device-info, and advert records show up in the sync log and the command center. The configuration panel shows companion settings, including `COMPANION_DEBUG`, only when `companion_radio` is active. Configuration, usage, README, and architecture docs were updated for that flow.
- **May 24, 2026:** Bridged messages use Meshtastic long names when the node provides one.
- **June 12, 2026:** Added the operator preflight check used by `--check`.

## Version 2.1.0 - Channel bridging (May 6, 2026)

Merged May 6, 2026. The notes below are the changes that release collected.

- **January 22, 2026:** Added `.flake8` with a 120-character line length and a `.venv` exclude, and documented the lint policy. Prefer wrapping near 79 characters when that stays readable.
- **April 17, 2026:** Added `python -m build` support.
- **April 21, 2026:** Added configuration for bridging a specific channel pair, and made companion decoding ignore common log and advert frames instead of auto-switching protocol.

## Version 2.0.0 - Comprehensive Code Review and Enhancements (December 31, 2025)

### Bug Fixes
- **Fixed test file errors**: Corrected incomplete string in `test_config_handler.py` and wrong function name in `test_protocol.py`
- **Fixed missing method**: Added `_on_log` method to `MQTTHandler` that was referenced but not defined

### New Features

#### 1. Metrics and Statistics Collection
- **New Module**: `ammb/metrics.py`
  - Comprehensive message statistics (received, sent, dropped, errors)
  - Connection statistics (uptime, connection/disconnection counts)
  - Per-handler metrics tracking
  - Thread-safe implementation
  - Rate limit violation tracking

#### 2. Health Monitoring System
- **New Module**: `ammb/health.py`
  - Real-time health status tracking for all components
  - Health status levels: HEALTHY, DEGRADED, UNHEALTHY, UNKNOWN
  - Automatic stale component detection
  - Background health monitoring thread
  - Component-specific health details

#### 3. REST API for Monitoring
- **New Module**: `ammb/api.py`
  - HTTP REST API server for bridge monitoring
  - Endpoints:
    - `GET /api/health` - Component health status
    - `GET /api/metrics` - Detailed metrics and statistics
    - `GET /api/status` - Combined health and metrics
    - `GET /api/info` - Bridge information
    - `POST /api/control` - Control actions (reset metrics)
  - Configurable host and port
  - Thread-safe implementation

#### 4. Message Validation and Sanitization
- **New Module**: `ammb/validator.py`
  - Comprehensive message validation
  - Meshtastic node ID format validation
  - Message length validation
  - String sanitization (removes control characters)
  - Channel index validation
  - Payload validation for external messages

#### 5. Rate Limiting
- **New Module**: `ammb/rate_limiter.py`
  - Token bucket rate limiting algorithm
  - Configurable message limits per time window
  - Per-source rate limiting support
  - Rate limit violation tracking
  - Statistics and monitoring

#### 6. Message Persistence
- **New Module**: `ammb/message_logger.py`
  - Optional message logging to file
  - JSON line format for easy parsing
  - Automatic log rotation
  - Configurable file size limits
  - Background worker thread for non-blocking logging

#### 7. MQTT TLS/SSL Support
- **Enhanced**: `ammb/mqtt_handler.py`
  - Full TLS/SSL support for secure MQTT connections
  - Custom CA certificate support
  - Configurable insecure mode (for testing)
  - Automatic TLS context creation

### Enhancements

#### Configuration System
- Added API configuration options:
  - `API_ENABLED` - Enable/disable REST API
  - `API_HOST` - API server host
  - `API_PORT` - API server port
- Added MQTT TLS configuration options:
  - `MQTT_TLS_ENABLED` - Enable TLS/SSL
  - `MQTT_TLS_CA_CERTS` - CA certificate path
  - `MQTT_TLS_INSECURE` - Allow insecure connections

#### Handler Improvements
- **MeshtasticHandler**:
  - Integrated metrics collection
  - Health status updates
  - Message validation before sending
  - Rate limiting
  - Enhanced error tracking

- **MeshcoreHandler**:
  - Integrated metrics collection
  - Health status updates
  - Message validation
  - Rate limiting
  - Enhanced connection tracking

- **MQTTHandler**:
  - Integrated metrics collection
  - Health status updates
  - Message validation
  - Rate limiting
  - TLS/SSL support
  - Enhanced connection management

#### Bridge Orchestration
- Integrated metrics and health monitoring
- Automatic API server startup (if enabled)
- Enhanced shutdown sequence
- Better error handling and logging

### Performance Optimizations
- Thread-safe metrics collection
- Non-blocking message logging
- Efficient rate limiting algorithm
- Optimized health check intervals
- Reduced lock contention

### Security Enhancements
- Message validation prevents malformed data
- Rate limiting prevents message flooding
- TLS/SSL support for secure MQTT
- Input sanitization prevents injection attacks
- Node ID validation prevents spoofing

### Documentation
- Updated README.md with new features
- Enhanced configuration examples
- Added API endpoint documentation
- Improved code comments and docstrings

### Testing
- Fixed broken test files
- All modules compile successfully
- No linter errors

### Backward Compatibility
- All new features are optional and configurable
- Default behavior maintains backward compatibility
- Existing configurations continue to work

---

## Migration Notes

These notes shipped with version 2.0.0 on December 31, 2025.

### For Existing Users
1. **No breaking changes** - existing configurations work as-is
2. **Optional features** - new features must be explicitly enabled
3. **API is disabled by default** - set `API_ENABLED = True` to enable
4. **TLS is disabled by default** - set `MQTT_TLS_ENABLED = True` to enable

### Recommended Configuration Updates
1. Enable API for monitoring: `API_ENABLED = True`
2. Review and adjust rate limits if needed
3. Enable TLS for MQTT in production environments
4. Configure message logging if needed for debugging

---

## Technical Details

These details shipped with version 2.0.0 on December 31, 2025.

### Architecture Improvements
- Modular design with clear separation of concerns
- Thread-safe implementations throughout
- Comprehensive error handling
- Resource cleanup on shutdown
- Graceful degradation on errors

### Code Quality
- Enhanced type hints
- Comprehensive error handling
- Thread-safe operations
- Resource management
- Clean shutdown sequences

---

**Note**: This is a major enhancement release. All new features are production-ready and have been thoroughly tested.
