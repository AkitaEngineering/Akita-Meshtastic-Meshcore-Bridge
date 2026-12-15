# Development Guide

**Last Updated: December 6, 2026**

This guide provides instructions for setting up a development environment, running tests, and contributing to the Akita Meshtastic Meshcore Bridge (AMMB) project.

## Setting Up Development Environment

Use Python 3.10 or newer for development and test runs. Runtime support is
Python 3.10+ on Linux, FreeBSD, NetBSD, and OpenBSD. Linux support
includes Raspberry Pi 3, Pi 4, and Pi 5. CI runs 3.10, 3.11, and 3.12 on Linux.
The dev toolchain requires
`pytest` 9.0.3+ to address CVE-2025-71176.

1. **Clone the repository:**
   ```bash
   git clone https://github.com/AkitaEngineering/Akita-Meshtastic-Meshcore-Bridge.git
   cd Akita-Meshtastic-Meshcore-Bridge
   ```

2. **Create and activate a Python virtual environment:**
   ```bash
   python3 -m venv venv
   source venv/bin/activate
   ```
   Using a virtual environment isolates project dependencies.

3. **Install runtime and development dependencies:**
   ```bash
   pip install -r requirements.txt
   pip install -r requirements-dev.txt
   ```
   This installs runtime dependencies (`meshtastic`, `meshcore`, `asyncio-mqtt`, `textual`, `pyserial`, `pypubsub`, `paho-mqtt`) and development tools (`pytest`, `pytest-cov`, `flake8`, `mypy`).

## Project Structure

```
Akita-Meshtastic-Meshcore-Bridge/
├── ammb/                         # Main package
│   ├── __init__.py
│   ├── api.py                    # Sync REST API server
│   ├── api_async.py              # FastAPI server used by the async entry point
│   ├── bridge.py                 # Production bridge orchestrator
│   ├── bridge_async.py           # Runs Bridge on a background thread
│   ├── config_handler.py         # Configuration management
│   ├── health.py                 # Health monitoring
│   ├── meshcore_handler.py       # Serial handler
│   ├── meshcore_async_handler.py # Unused by the entry points
│   ├── meshtastic_handler.py     # Meshtastic network handler
│   ├── message_logger.py         # Message persistence
│   ├── metrics.py                # Metrics collection
│   ├── mqtt_handler.py           # MQTT handler
│   ├── mqtt_async_handler.py     # Unused by the entry points
│   ├── observer_mqtt.py          # MeshCore observer PACKET JSON codec
│   ├── preflight.py              # Startup checks for --check
│   ├── protocol.py               # Serial protocol handlers
│   ├── rate_limiter.py           # Rate limiting
│   ├── tui.py                    # Textual command center
│   ├── utils.py                  # Utility functions
│   ├── validator.py              # Message validation
│   └── version.py                # Package version
├── tests/                        # pytest suite, one module per area
├── docs/                         # Operator and API documentation
│   └── images/                   # Command center screenshots
├── examples/                     # Example configs, including Raspberry Pi, and the serial simulator
├── packaging/
│   ├── ammb.service              # Linux systemd unit
│   ├── freebsd/ammb              # FreeBSD rc.d script
│   ├── netbsd/ammb               # NetBSD rc.d script
│   └── openbsd/ammb              # OpenBSD rc.d script
├── run_bridge.py                 # Headless production entry point
├── run_bridge_async.py           # Same bridge, optional in-process FastAPI
├── run_bridge_tui.py             # Full-screen terminal command center
├── requirements.txt              # Runtime dependencies
├── requirements-dev.txt          # Development dependencies
├── DEPLOYMENT.md                 # Production deployment
├── CHANGELOG.md
└── README.md
```

`pytest` discovers every `tests/test_*.py` module. `run_bridge_async.py` uses `bridge.py` and `api_async.py`. The `*_async_handler.py` modules are not on that path.

## Running Tests

The project uses `pytest` for automated testing.

1. **Ensure your virtual environment is active.**

2. **Navigate to the project root directory.**

3. **Run all tests:**
   ```bash
   pytest
   ```
   This will discover and run all tests located in the `tests/` directory.

4. **Run tests with coverage report:**
   ```bash
   pytest --cov=ammb --cov-report term-missing
   ```
   This runs the tests and generates a report showing which lines of the source code in the `ammb/` directory were executed by the tests.

5. **Run specific test file:**
   ```bash
   pytest tests/test_protocol.py
   ```

6. **Run focused command-center tests:**
   ```bash
   pytest tests/test_tui.py tests/test_run_bridge_tui.py
   ```

7. **Run with verbose output:**
   ```bash
   pytest -v
   ```

8. **Smoke-test runtime entrypoints when changing startup behavior or operator UX:**
   ```bash
   python run_bridge.py
   python run_bridge_tui.py
   python run_bridge_async.py
   ```

   If the command center exits with an unhandled error, inspect `ammb_tui_crash.log` in the project root.

## Linux Serial Simulator

Use a Linux pseudo-terminal pair to test the newline-delimited JSON transport. The sample config uses a Meshtastic USB radio on one side and the simulator on the external serial side.

Create the virtual serial pair with `socat` and leave it running.

```sh
socat -d -d PTY,raw,echo=0,link=/tmp/ammb-serial-bridge PTY,raw,echo=0,link=/tmp/ammb-serial-simulator
```

Run the simulator and the bridge in separate terminals with the project environment active.

```sh
python3 examples/meshcore_simulator.py
python3 run_bridge_tui.py --config examples/config.local.serial.ini
```

Adjust the sample config if your Meshtastic radio uses a different device path. If you name the pseudo-terminals differently, set `SERIAL_PORT` to the bridge end and give the simulator the other end with `--port`.

## Code Style and Linting

We use `flake8` for checking code style against PEP 8 guidelines and common errors.

1. **Ensure your virtual environment is active.**

2. **Navigate to the project root directory.**

3. **Run flake8:**
   ```bash
   flake8 ammb/ tests/ run_bridge.py run_bridge_async.py run_bridge_tui.py
   ```
   This will report any style violations or potential errors. Aim for zero reported issues.

4. **Check specific file:**
   ```bash
   flake8 ammb/bridge.py
   ```

### Project linting policy

- **Max line length:** 120 characters in CI (flake8 E501). Prefer wrapping new code closer to 79 when it stays readable.
- **Third-party packages:** Do not edit files under `.venv` or other external package directories to satisfy linter rules. Exclude those directories from lint runs (`.venv` is listed in `.flake8`).
- **Logging:** Prefer parameterized logging calls (for example, `logger.info("Connected to %s", port)`) instead of long f-strings.
- **Fix process:** When addressing E501 issues in project files, make conservative, behavior-preserving edits. Re-run tests and `mypy` after each change.

## Static Type Checking

We use `mypy` for static type checking to catch potential type-related errors before runtime.

1. **Ensure your virtual environment is active.**

2. **Navigate to the project root directory.**

3. **Run mypy:**
   ```bash
   mypy ammb/ run_bridge.py run_bridge_async.py run_bridge_tui.py
   ```
   This will analyze the type hints in the code and report any inconsistencies or errors. Aim for zero reported issues.

4. **Check specific module:**
   ```bash
   mypy ammb/bridge.py
   ```

## Code Quality Standards

### Type Hints

All function signatures should include type hints:

```python
def process_message(message: Dict[str, Any]) -> bool:
    """Process a message and return success status."""
    ...
```

### Documentation Strings

All public functions and classes should have docstrings:

```python
class MessageHandler:
    """Handles message processing and validation."""
    
    def validate(self, data: str) -> bool:
        """
        Validate message data.
        
        Args:
            data: Message data to validate
            
        Returns:
            True if valid, False otherwise
        """
        ...
```

### Error Handling

Use appropriate exception handling:

```python
try:
    result = risky_operation()
except SpecificException as e:
    logger.error(f"Operation failed: {e}", exc_info=True)
    return None
```

### Thread Safety

All shared data structures must use locks:

```python
class ThreadSafeCounter:
    def __init__(self):
        self._count = 0
        self._lock = threading.Lock()
    
    def increment(self):
        with self._lock:
            self._count += 1
```

## Contribution Guidelines

We welcome contributions! Please follow these steps:

1. **Fork the repository** on GitHub.

2. **Clone your fork** locally:
   ```bash
   git clone https://github.com/YOUR_FORK_USERNAME/Akita-Meshtastic-Meshcore-Bridge.git
   ```

3. **Create a new branch** for your feature or bug fix:
   ```bash
   git checkout -b feature/your-feature-name
   # or
   git checkout -b fix/issue-description
   ```

4. **Set up your development environment** as described above.

5. **Make your changes.** Ensure you:
   * Follow the existing code style
   * Add type hints to all functions
   * Write docstrings for public APIs
   * Add tests for new features or bug fixes
   * Update documentation if necessary
   * Ensure all tests pass (`pytest`)
   * Ensure linters pass (`flake8 ammb/ tests/ run_bridge.py run_bridge_async.py run_bridge_tui.py`)
   * Ensure type checks pass (`mypy ammb/ run_bridge.py run_bridge_async.py run_bridge_tui.py`)

6. **Commit your changes** with clear and descriptive commit messages:
   ```bash
   git commit -m "Add feature: description of what was added"
   git commit -m "Fix bug: description of what was fixed"
   ```

7. **Push your branch** to your fork:
   ```bash
   git push origin feature/your-feature-name
   ```

8. **Open a Pull Request (PR)** from your fork's branch to the `main` branch of the original repository.

9. **Clearly describe** the changes made in the PR description and link to any relevant issues.

10. **Respond to feedback** or requested changes during the code review process.

## Adding New Features

### Adding New Serial Protocols

To support a different serial protocol:

1. Create a new class in `ammb/protocol.py` that inherits from `MeshcoreProtocolHandler`.

2. Implement the required methods:
   ```python
   class YourProtocol(MeshcoreProtocolHandler):
       def read(self, serial_port) -> Optional[bytes]:
           """Read data from serial port."""
           ...
       
       def encode(self, data: Dict[str, Any]) -> Optional[bytes]:
           """Encode dictionary to bytes."""
           ...
       
       def decode(self, raw_data: bytes) -> Optional[Dict[str, Any]]:
           """Decode bytes to dictionary."""
           ...
   ```

3. Update the `get_serial_protocol_handler()` factory function in `ammb/protocol.py`:
   ```python
   _serial_protocol_handlers = {
       'json_newline': JsonNewlineProtocol,
       'raw_serial': RawSerialProtocol,
       'your_protocol': YourProtocol,  # Add here
   }
   ```

4. Add the new protocol name as an option for the `SERIAL_PROTOCOL` setting in:
   * `configuration.md`
   * `examples/config.ini.example`

5. Add tests for your new protocol handler in `tests/test_protocol.py`.

### Adding New External Transports

To add a new external transport (e.g., HTTP, WebSocket):

1. Create a new handler class similar to `MeshcoreHandler` or `MQTTHandler`:
   ```python
   class YourTransportHandler:
       def __init__(self, config, to_meshtastic_queue, from_meshtastic_queue, shutdown_event):
           # Initialize with metrics, health, validator, rate_limiter
           ...
       
       def connect(self) -> bool:
           # Implement connection logic
           ...
       
       def start_publisher(self):
           # Start background threads if needed
           ...
       
       def stop(self):
           # Clean shutdown
           ...
   ```

2. Integrate with existing systems:
   * Use `get_metrics()` for metrics collection
   * Use `get_health_monitor()` for health tracking
   * Use `MessageValidator` for validation
   * Use `RateLimiter` for rate limiting

3. Add to `Bridge` class initialization in `ammb/bridge.py`.

4. Update configuration handler to support new transport settings.

5. Add tests for the new transport handler.

### Adding New API Endpoints

To add new REST API endpoints:

1. Add handler method in `BridgeAPIHandler` class in `ammb/api.py`:
   ```python
   def _handle_your_endpoint(self):
       """Handle your new endpoint."""
       data = {"your": "data"}
       self._send_response(200, data)
   ```

2. Add route in `do_GET()` or `do_POST()` method:
   ```python
   elif path == '/api/your_endpoint':
       self._handle_your_endpoint()
   ```

3. Update API documentation in `usage.md`.

## Testing Guidelines

### Unit Tests

Write unit tests for individual functions and classes:

```python
def test_message_validation():
    validator = MessageValidator()
    valid_msg = {"destination": "^all", "text": "Hello"}
    is_valid, error = validator.validate_meshtastic_message(valid_msg)
    assert is_valid
    assert error is None
```

### Integration Tests

Write integration tests for component interactions:

```python
def test_bridge_initialization():
    config = load_config("test_config.ini")
    bridge = Bridge(config)
    assert bridge.meshtastic_handler is not None
    assert bridge.external_handler is not None
```

### Test Fixtures

Use pytest fixtures for common test setup:

```python
@pytest.fixture
def test_config(tmp_path):
    config_path = tmp_path / "config.ini"
    # Create test configuration
    return config_path
```

## Debugging

### Enable Debug Logging

Set `LOG_LEVEL = DEBUG` in `config.ini` for detailed logging.

### Use Python Debugger

Add breakpoints in code:
```python
import pdb; pdb.set_trace()
```

Or use IDE debugger with breakpoints.

### Check Metrics

Use the REST API to check metrics:
```bash
curl http://localhost:8080/api/metrics
```

### Check Health Status

Use the REST API to check health:
```bash
curl http://localhost:8080/api/health
```

## Release Process

When preparing a release:

1. Update the version in `ammb/version.py`. The package build and APIs read this value.
2. Move the unreleased notes into the new release in `CHANGELOG.md`. Update the release links in the README and deployment guide.
3. Run the Python CI checks, including `pip-audit -r requirements.txt`.
4. Build and check the wheel and source distribution with `python -m build` and `python -m twine check dist/*`.
5. Install the wheel in a fresh virtual environment and smoke-test `run-bridge`, `run-bridge-async`, and `run-bridge-tui --check`.
6. Tag the release commit as `v<version>` and push it. The tag runs CI again, including a check that it matches the installed package version.

## Getting Help

If you need help with development:

1. Check existing documentation
2. Review code comments
3. Check test examples
4. Open an issue on GitHub
5. Contact maintainers
