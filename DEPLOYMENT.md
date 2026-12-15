# Akita Meshtastic Meshcore Bridge Deployment Guide

**Last Updated: December 7, 2026**

Current release: [2.3.0](https://github.com/AkitaEngineering/Akita-Meshtastic-Meshcore-Bridge/releases/tag/v2.3.0). Platform notes below for FreeBSD, NetBSD, OpenBSD, and Raspberry Pi are newer than that tag.

Operator guides: [Usage](docs/usage.md), [Configuration](docs/configuration.md), [REST API](docs/api.md).

## Prerequisites
- Python 3.10+ (recommended: 3.11 or 3.12)
- All hardware connected and serial ports identified
- MQTT broker (if using MQTT transport)
- A dedicated OS user that can access the serial devices. On Linux, find the assigned group with `stat -Lc '%G' /dev/ttyACM0`, using your device path. Common groups include `dialout` and `uucp`. The BSD instructions below use `dialer`.

## Installation
1. Clone the repository:
   ```sh
   git clone https://github.com/AkitaEngineering/Akita-Meshtastic-Meshcore-Bridge.git
   cd Akita-Meshtastic-Meshcore-Bridge
   ```
2. Create and activate a virtual environment:
   ```sh
   python3 -m venv .venv
   . .venv/bin/activate
   ```
3. Install dependencies:
   ```sh
   pip install -r requirements.txt
   ```

## Configuration
- Copy `examples/config.ini.example` to the config path for the service, or to `config.ini` in the working directory.
  Linux systemd and OpenBSD rc.d use `/etc/ammb/config.ini`. FreeBSD rc.d uses `/usr/local/etc/ammb/config.ini`. NetBSD rc.d uses `/usr/pkg/etc/ammb/config.ini`.
- Set the serial device paths, baud rate, MQTT, and API settings. On Linux, run `python3 -m serial.tools.list_ports -v` to identify the radios. Use `/dev/serial/by-id/` links where available. USB radios typically appear as `/dev/ttyACM*` or `/dev/ttyUSB*`.
- Ensure `SERIAL_PROTOCOL` matches your device (`companion_radio` for MeshCore USB).
- For production MQTT, enable TLS (`MQTT_TLS_ENABLED = True`) and set credentials.
- If the REST API is enabled, set `API_TOKEN` and keep `API_HOST = 127.0.0.1` unless you terminate TLS at a reverse proxy.

## Production entry point
Use the headless production runtime:

```sh
python run_bridge.py --config /etc/ammb/config.ini
```

The same bridge is also available as:

```sh
python run_bridge_async.py --config /etc/ammb/config.ini
```

That wrapper adds an optional in-process FastAPI server. It is not a second protocol implementation.

Before first start:

```sh
python run_bridge_tui.py --check --config /etc/ammb/config.ini
```

## systemd
A unit file lives at `packaging/ammb.service`.

1. Copy the application to `/opt/ammb` and the unit to `/etc/systemd/system/ammb.service`.
2. Create the `ammb` user and add it to the groups that own its serial devices. The service uses the groups configured for that user.
3. Install the venv and config as referenced in the unit.
4. Enable and start:

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now ammb.service
sudo systemctl status ammb.service
```

The unit restarts on failure. Watch logs with `journalctl -u ammb.service -f`.
The production entry points handle `SIGTERM` and flush message logs
before exiting. Fatal preflight findings prevent startup and are reported in the
journal; run the explicit `--check` command for the full diagnostic report.

## Raspberry Pi 3, Pi 4, and Pi 5

Use 64-bit Raspberry Pi OS and the same systemd unit as other Linux hosts. Install Python from apt, clone the repository to `/opt/ammb`, and add the `ammb` user to `dialout`. `examples/config.raspberry-pi.ini` is a USB starting point. Run `python run_bridge.py` for an unattended Pi. The command center works when a terminal is attached.

USB radios show up as `/dev/ttyACM*` or `/dev/ttyUSB*` on all three boards. List them with `ls -l /dev/ttyACM* /dev/ttyUSB*`.

A radio wired to the 40-pin header uses physical pin 8 (GPIO 14, transmit), pin 10 (GPIO 15, receive), and a ground pin. Cross transmit and receive with the radio. The header is 3.3V logic.

The boot files are `/boot/firmware/config.txt` and `/boot/firmware/cmdline.txt` on Bookworm. On Bullseye and earlier they are `/boot/config.txt` and `/boot/cmdline.txt`. One card can carry all three models:

```
[pi3]
enable_uart=1
dtoverlay=disable-bt
[pi4]
enable_uart=1
dtoverlay=disable-bt
[pi5]
dtparam=uart0=on
[all]
```

On Pi 3 and Pi 4, remove `console=serial0,115200` from `cmdline.txt` so a login shell does not own the header. Reboot, then use `/dev/serial0`. `dtoverlay=disable-bt` puts the PL011 UART on that header. Without it, `/dev/serial0` is the mini UART and its baud follows the core clock. Preflight warns when the configured node resolves to `ttyS*`.

If the `hciuart` Bluetooth service is installed, disable it with `sudo systemctl disable --now hciuart` when using the `disable-bt` overlay.

On Pi 5, GPIO 14 and 15 appear as `/dev/ttyAMA0` after `dtparam=uart0=on`. `/dev/serial0` and `/dev/ttyAMA10` stay on the separate debug connector. Do not set `enable_uart=1` for the radio: on current firmware that can move the console onto the GPIO pins. Leave the debug console where it is, and do not start a getty on `/dev/ttyAMA0`.

`python run_bridge_tui.py --check` reports a missing GPIO node with the matching enable line, and it warns when a Pi 5 config still points at the debug connector.

## FreeBSD

The rc.d script is `packaging/freebsd/ammb`. It uses `daemon(8)` with restart supervision and writes the bridge log to `/var/log/ammb.log`. `service ammb stop` signals the supervisor, which forwards `SIGTERM` to the bridge.

1. Install Python and its native extensions, clone the repository, and create a virtual environment that can use the extensions. The package names below are for FreeBSD 14.4 with Python 3.12. Use the prefix that matches your installed Python.

   ```sh
   pkg install git python3 py312-cryptography py312-pycryptodome py312-protobuf py312-pydantic2 py312-pyyaml
   git clone https://github.com/AkitaEngineering/Akita-Meshtastic-Meshcore-Bridge.git /usr/local/ammb
   cd /usr/local/ammb
   python3 -m venv --system-site-packages .venv
   .venv/bin/python -m pip install -r requirements.txt
   ```

2. Create `/usr/local/etc/ammb` and copy the config to `/usr/local/etc/ammb/config.ini`. Use `/dev/cuaU0` for the first USB serial device, or `/dev/cuau0` for the first on-board UART. These are callout devices.
3. Create the service user and let `dialer` open the serial nodes:

```sh
pw useradd ammb -d /usr/local/ammb -s /usr/sbin/nologin -c "AMMB bridge"
pw groupmod dialer -m ammb
```

```
# /etc/devfs.rules
[localrules=10]
add path 'cuaU*' mode 0660 group dialer
add path 'cuau*' mode 0660 group dialer
```

```
# /etc/rc.conf
devfs_system_ruleset="localrules"
```

Then `service devfs restart`.

4. Install and enable the service:

```sh
install -m 0555 packaging/freebsd/ammb /usr/local/etc/rc.d/ammb
sysrc ammb_enable=YES
service ammb start
```

Follow the log with `tail -f /var/log/ammb.log`. To change the account that runs the bridge, set `ammb_bridge_user` in `/etc/rc.conf`. Paths with spaces are not supported in the rc variables. Set `MESSAGE_LOG_FILE` to an absolute path. The script was written for the `daemon(8)` in FreeBSD 13.2 and later, which provides `-o` and `-H`.

## NetBSD

The script at `packaging/netbsd/ammb` uses the pkgsrc `daemonize` utility to run the bridge under a dedicated account. `service ammb stop` sends `SIGTERM` to the bridge and waits for it to exit. Follow the log with `tail -f /var/log/ammb.log`.

1. With a pkgin repository configured, install Python and its native extensions. This example uses NetBSD 11.0 on amd64 with Python 3.12 and the default pkgsrc prefix `/usr/pkg`.

   ```sh
   pkgin install ca-certificates git-base daemonize python312 py312-pip \
       py312-cryptography py312-cryptodome py312-protobuf py312-pydantic py312-yaml
   git clone https://github.com/AkitaEngineering/Akita-Meshtastic-Meshcore-Bridge.git /usr/pkg/ammb
   cd /usr/pkg/ammb
   /usr/pkg/bin/python3.12 -m venv --system-site-packages .venv
   .venv/bin/python -m pip install -r requirements.txt
   ```

2. Create the service account, copy the configuration, and prepare the log file.

   ```sh
   useradd -g '=uid' -G dialer -d /usr/pkg/ammb -s /sbin/nologin ammb
   install -d -o root -g ammb -m 0750 /usr/pkg/etc/ammb
   install -o root -g ammb -m 0640 examples/config.ini.example /usr/pkg/etc/ammb/config.ini
   touch /var/log/ammb.log
   chown ammb /var/log/ammb.log
   chmod 0600 /var/log/ammb.log
   ```

3. Set the serial paths in `/usr/pkg/etc/ammb/config.ini`. Check `dmesg` for the `ucom` or `com` unit numbers. USB serial callout nodes are `/dev/dtyU0`, `/dev/dtyU1`, and so on. On amd64, `com0` uses `/dev/dty00`. Choose a port that is free of the system console and login services. If a USB node is missing, create it with `./MAKEDEV ucom0` from `/dev`, using the corresponding unit number. Grant the `dialer` group access to the nodes you configured. For two USB radios, use these commands.

   ```sh
   chgrp dialer /dev/dtyU0 /dev/dtyU1
   chmod 0660 /dev/dtyU0 /dev/dtyU1
   ```

4. Install the service, set `ammb=YES` in `/etc/rc.conf`, and start it.

   ```sh
   install -m 0555 packaging/netbsd/ammb /etc/rc.d/ammb
   service ammb start
   service ammb status
   ```

Override `ammb_user`, `ammb_chdir`, `ammb_python`, `ammb_config`, `ammb_logfile`, or `ammb_daemonize` in `/etc/rc.conf` or `/etc/rc.conf.d/ammb` as needed. The service account needs read access to the config and write access to the log. Use an absolute path for `MESSAGE_LOG_FILE` if you enable it.

## OpenBSD

The rc.d script is `packaging/openbsd/ammb`. It starts the same `run_bridge.py` in the background and sends logs to syslog at `daemon.info`. `rcctl stop ammb` sends `SIGTERM`.

1. Install the OpenBSD Python packages and create a virtual environment that can use the native extensions. On OpenBSD 7.9, `py3-pip` installs the default Python 3 interpreter.

   ```sh
   pkg_add git py3-pip py3-cryptography py3-cryptodome py3-protobuf py3-pydantic py3-yaml
   git clone https://github.com/AkitaEngineering/Akita-Meshtastic-Meshcore-Bridge.git /usr/local/ammb
   cd /usr/local/ammb
   python3 -m venv --system-site-packages .venv
   .venv/bin/python -m pip install -r requirements.txt
   ```

2. Create `/etc/ammb` and copy the config to `/etc/ammb/config.ini`. USB serial callout devices are `/dev/cuaU0`, `/dev/cuaU1`, and so on, once `ucom(4)` attaches.
3. Create the service user in the `dialer` group:

```sh
useradd -L daemon -s /sbin/nologin -d /usr/local/ammb -c "AMMB bridge" -g =uid ammb
usermod -G dialer ammb
```

4. Install and enable the service:

```sh
install -m 0555 packaging/openbsd/ammb /etc/rc.d/ammb
rcctl enable ammb
rcctl start ammb
```

Read logs with `tail -f /var/log/daemon`. Set `MESSAGE_LOG_FILE` to an absolute path. Override `ammb_flags`, `ammb_user`, or `ammb_logger` from `/etc/rc.conf.local` when the install location differs.

## Operational Notes
- Only one process can access a serial port at a time.
- `MESHTASTIC_RETRY_ON_BOOT = True` keeps the process running if a radio appears after boot.
- Optional `MESSAGE_LOG_FILE` writes forwarded messages as JSON lines.
- Monitor `/api/health` when the API is enabled (`Authorization: Bearer <token>` if configured).
- To update, pull the latest code, reinstall requirements if needed, and restart the service.

## Troubleshooting
- **Serial port access denied.** Ensure no other process is using the port. On Linux check the device group with `stat -Lc '%G'` and grant the service user membership. On FreeBSD and OpenBSD it belongs to `dialer` and uses a callout node (`/dev/cuaU*` or FreeBSD `/dev/cuau*`). On NetBSD use a `/dev/dty*` callout node and grant `dialer` read/write access as shown above.
- **No messages/events:** Check device connection and config. Enable debug logging for more details.
- **API 401:** An `API_TOKEN` is configured. Send `Authorization: Bearer <token>` or `X-API-Token`.

## Support
- See README.md for more details and contact info.
