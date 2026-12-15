"""Command Center flow for a two-way radio delivery test."""

from __future__ import annotations

from typing import Callable

from rich.console import Group
from rich.text import Text
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, Input, Select, Static

from .config_handler import BridgeConfig
from .route_verification import TO_EXTERNAL, VerificationLeg, VerificationSnapshot
from .routing import RoutingActivity, serial_channel_pair


class VerifyRouteScreen(ModalScreen[None]):
    """Display route tests and accept observations from an independent receiver."""

    DEFAULT_CSS = """
    VerifyRouteScreen {
        align: center middle;
        background: #0b0b0b 75%;
    }
    #verify-route {
        width: 82;
        max-width: 96%;
        height: 88%;
        border: heavy #b87333;
        background: #151515;
        padding: 1 2;
    }
    #verify-title, #verify-instructions, #verify-results, #verify-notice {
        height: auto;
    }
    #verify-notice {
        color: #e2ac79;
    }
    #verify-buttons {
        height: 3;
    }
    #verify-buttons Button {
        min-width: 0;
        height: 3;
        padding: 0;
    }
    """

    BINDINGS = [Binding("escape", "close", "Close")]

    def __init__(self, config: BridgeConfig, running_activity: Callable[[], RoutingActivity | None]):
        super().__init__()
        self.config = config
        self.running_activity = running_activity
        self.activity = running_activity()
        self.pair = serial_channel_pair(config)
        self.observer_mode = config.external_transport == "mqtt" and config.mqtt_payload_format == "observer"
        current_protocol = self.activity.snapshot().serial_protocol if self.activity else None
        protocol = current_protocol or config.serial_protocol
        self.companion_mode = config.external_transport == "serial" and protocol == "companion_radio"
        self.supported = bool((config.meshtastic_port or "").strip()) and (self.companion_mode or self.observer_mode)

    def compose(self) -> ComposeResult:
        with Vertical(id="verify-route"):
            yield Static(Text("VERIFY ROUTE", style="bold #e2ac79"), id="verify-title")
            with VerticalScroll():
                if self.supported:
                    instructions = (
                        "Send each code as a channel message from the indicated mesh. "
                        "Enter it below after reading it on a separate radio at the destination."
                    )
                    if self.observer_mode:
                        instructions += (
                            " For the MeshCore receive test, listen on the channel used by your MQTT-to-RF gateway."
                        )
                    yield Static(instructions, id="verify-instructions")
                    if self.companion_mode and self.pair is None:
                        yield Select(
                            [(f"Channel {index} on both meshes", index) for index in range(8)],
                            value=0, allow_blank=False, id="verify-channel",
                        )
                    yield Static(id="verify-results")
                    yield Input(placeholder="Code seen on the receiving radio", id="verify-receipt", max_length=32)
                    yield Static(id="verify-notice")
                else:
                    yield Static(
                        "Verify Route needs a Meshtastic radio and either a MeshCore companion "
                        "serial connection or MQTT in observer mode.", id="verify-instructions",
                    )
            with Horizontal(id="verify-buttons"):
                if self.supported:
                    yield Button("New test", id="verify-start")
                    yield Button("Record receipt", id="verify-confirm")
                yield Button("Close", id="verify-close")

    def on_mount(self) -> None:
        if self.supported:
            self.refresh_results()
            self.set_interval(1.0, self.refresh_results)

    def start_test(self) -> None:
        activity = self.running_activity()
        if activity is None:
            self.query_one("#verify-notice", Static).update("Start the bridge before starting a test.")
            return
        if self.observer_mode:
            meshtastic, meshcore = self.config.meshtastic_channel_index or 0, None
        elif self.pair is not None:
            meshtastic, meshcore = self.pair
        else:
            channel = self.query_one("#verify-channel", Select).value
            if not isinstance(channel, int):
                return
            meshtastic = meshcore = channel
        activity.verification.start(meshtastic, meshcore)
        self.activity = activity
        self.query_one("#verify-receipt", Input).value = ""
        self.query_one("#verify-notice", Static).update("")
        self.refresh_results()

    def record_receipt(self) -> None:
        if self.activity is None:
            return
        entry = self.query_one("#verify-receipt", Input)
        message = self.activity.verification.confirm(entry.value)
        self.query_one("#verify-notice", Static).update(message)
        self.refresh_results()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        self.record_receipt()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "verify-start":
            self.start_test()
        elif event.button.id == "verify-confirm":
            self.record_receipt()
        else:
            self.action_close()

    def action_close(self) -> None:
        self.dismiss()

    def refresh_results(self) -> None:
        snapshot = self.activity.verification.snapshot() if self.activity else VerificationSnapshot()
        result = self.query_one("#verify-results", Static)
        receipt = self.query_one("#verify-receipt", Input)
        receipt.disabled = not any(
            leg.handed_off_at and not leg.confirmed_at for leg in snapshot.legs
        ) or not snapshot.seconds_remaining
        self.query_one("#verify-confirm", Button).disabled = receipt.disabled
        if not snapshot.legs:
            result.update("Start a test to generate a code for each direction.")
            return
        if all(leg.confirmed_at for leg in snapshot.legs):
            heading = Text("Both directions confirmed", style="bold green")
        elif snapshot.seconds_remaining:
            minutes, seconds = divmod(snapshot.seconds_remaining, 60)
            heading = Text(f"Test expires in {minutes}:{seconds:02d}", style="bold")
        else:
            heading = Text("Test expired", style="bold #e2ac79")
        rows = [heading]
        for leg in snapshot.legs:
            rows.extend((Text(""), *self.render_leg(leg)))
        result.update(Group(*rows))

    def render_leg(self, leg: VerificationLeg) -> tuple[Text, ...]:
        to_meshcore = leg.direction == TO_EXTERNAL
        title = "Meshtastic → MeshCore" if to_meshcore else "MeshCore → Meshtastic"
        if leg.source_channel is None:
            instructions = " · send on an observer channel"
        else:
            instructions = f" · send on ch {leg.source_channel}"
        if not (to_meshcore and self.observer_mode):
            instructions += f", listen on ch {leg.handoff_channel}"
        prompt = Text(title + instructions)
        prompt.append(f"\n{leg.code}", style="bold #e2ac79")

        if leg.arrived_at is None:
            return prompt, Text("Awaiting bridge reception")
        arrival = f"Bridge received {leg.arrived_at:%H:%M:%S}"
        if leg.arrived_channel is not None:
            arrival += f" on ch {leg.arrived_channel}"
        if leg.handed_off_at is None:
            return prompt, Text(arrival), Text(leg.issue or "Awaiting handoff", style="#e2ac79")
        if not to_meshcore:
            handoff = f"Meshtastic send submitted on ch {leg.handoff_channel}"
        elif self.observer_mode:
            handoff = "MQTT client accepted observer publish"
        else:
            handoff = f"MeshCore serial write completed for ch {leg.handoff_channel}"
        status = (
            Text(f"Operator confirmed reception {leg.confirmed_at:%H:%M:%S}", style="green")
            if leg.confirmed_at else Text("Handed off · reception unverified", style="#e2ac79")
        )
        return prompt, Text(f"{arrival} · {handoff} {leg.handed_off_at:%H:%M:%S}"), status
