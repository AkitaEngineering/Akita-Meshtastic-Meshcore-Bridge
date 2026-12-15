"""Terminal charts for recent bridge activity."""

from __future__ import annotations

import time
from datetime import datetime
from typing import Callable

from rich.console import Group, RenderableType
from rich.table import Table
from rich.text import Text
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, Static

from .history import LIVE_MINUTES, MINUTE, HistorySample, HistorySnapshot, history_minute

_BARS = "▁▂▃▄▅▆▇█"
_ACCENT = "#e2ac79"
_COLORS = ("#83c8ed", "#e2ac79", "#bcbcbc")


def _sparkline(values: list[int | None], ceiling: int) -> str:
    return "".join(
        " " if value is None else "·" if value == 0 else _BARS[(value * len(_BARS) - 1) // ceiling]
        for value in values
    )


def _peak_series(
    slots: list[list[HistorySample]], project: Callable[[HistorySample], int],
) -> list[int | None]:
    return [max((project(sample) for sample in slot), default=None) for slot in slots]


def _chart(rows: list[tuple[str, list[int | None], str]], markers: str) -> tuple[Table, int]:
    ceiling = max((value or 0 for _, series, _ in rows for value in series), default=0)
    table = Table.grid(padding=(0, 1))
    table.add_column(width=18, no_wrap=True)
    table.add_column(no_wrap=True)
    for label, series, color in rows:
        table.add_row(Text(label, style=color), Text(_sparkline(series, ceiling or 1), style=color))
    table.add_row("Events", Text(markers, style=_ACCENT))
    return table, ceiling


def render_history(snapshot: HistorySnapshot, queue_size: int, width: int, *, now: float | None = None) -> Group:
    now = time.time() if now is None else now
    end = history_minute(now)
    start = end - (LIVE_MINUTES - 1) * MINUTE
    columns = min(LIVE_MINUTES, max(1, width))
    slots: list[list[HistorySample]] = [[] for _ in range(columns)]

    def column(minute: int) -> int:
        return ((minute - start) // MINUTE) * columns // LIVE_MINUTES

    for sample in snapshot.samples:
        if start <= sample.minute <= end:
            slots[column(sample.minute)].append(sample)

    markers = [" "] * columns
    for event in snapshot.events:
        minute = history_minute(event.timestamp)
        if start <= minute <= end:
            index = column(minute)
            if event.kind == "link":
                markers[index] = "│"
            elif markers[index] != "│":
                markers[index] = "◆"

    heading = Text(f"{datetime.fromtimestamp(start):%H:%M} → {datetime.fromtimestamp(now):%H:%M} · last hour")
    sections: list[RenderableType] = [heading, Text("")]
    if not any(slots):
        sections.append(Text("Waiting for bridge samples."))
    else:
        sections.append(Text("QUEUE DEPTH · sampled peaks", style=f"bold {_ACCENT}"))
        queue_rows = [
            ("To external", _peak_series(slots, lambda sample: sample.peak_to_external), _COLORS[0]),
            ("To Meshtastic", _peak_series(slots, lambda sample: sample.peak_to_meshtastic), _COLORS[1]),
        ]
        queue_chart, peak = _chart(queue_rows, "".join(markers))
        sections.extend((queue_chart, Text(f"Peak queued {peak} · capacity {queue_size} per direction"), Text("")))
        sections.append(Text("TRAFFIC · per-minute counts", style=f"bold {_ACCENT}"))
        traffic_rows = []
        for label, key, color in (
            ("Meshtastic ingress", "received_to_external", _COLORS[0]),
            ("External handoff", "forwarded_to_external", _COLORS[0]),
            ("External ingress", "received_to_meshtastic", _COLORS[1]),
            ("Meshtastic handoff", "forwarded_to_meshtastic", _COLORS[1]),
            ("Dropped", "dropped", _COLORS[2]),
            ("Filtered", "filtered", _COLORS[2]),
            ("Rate-limited", "rate_limited", _COLORS[2]),
        ):
            traffic_rows.append((label, _peak_series(slots, lambda sample: sample.counts.get(key, 0)), color))
        traffic_chart, peak = _chart(traffic_rows, "".join(markers))
        sections.extend((traffic_chart, Text(f"Chart scale 0–{peak} messages per minute")))
        sections.append(Text("· zero   blank gaps   │ link changes   ◆ other events", style=_COLORS[2]))
        if columns < LIVE_MINUTES:
            sections.append(Text("Wider bins show the peak minute.", style=_COLORS[2]))
        sections.append(Text(""))

    sections.append(Text("RECENT EVENTS", style=f"bold {_ACCENT}"))
    if not snapshot.events:
        sections.append(Text("Waiting for bridge events."))
    for event in reversed(snapshot.events[-24:]):
        label = datetime.fromtimestamp(event.timestamp).strftime("%H:%M:%S")
        sections.append(Text.assemble((label, _COLORS[2]), " · ", event.detail))
    return Group(*sections)


class HistoryScreen(ModalScreen[None]):
    """Display one hour of traffic, queue depth, and events on a shared timeline."""

    BINDINGS = [Binding("escape", "close", "Close")]
    DEFAULT_CSS = """
    HistoryScreen {
        align: center middle;
        background: #0b0b0b 75%;
    }
    #history-panel {
        width: 92;
        max-width: 96%;
        height: 90%;
        border: heavy #b87333;
        background: #151515;
        padding: 1 2;
    }
    #history-title, #history-content {
        height: auto;
    }
    #history-close {
        width: auto;
    }
    """

    def __init__(self, snapshot: Callable[[], HistorySnapshot], queue_size: int) -> None:
        super().__init__()
        self.snapshot = snapshot
        self.queue_size = queue_size

    def compose(self) -> ComposeResult:
        with Vertical(id="history-panel"):
            yield Static(Text("BRIDGE HISTORY", style=f"bold {_ACCENT}"), id="history-title")
            with VerticalScroll():
                yield Static(id="history-content")
            yield Button("Close", id="history-close")

    def on_mount(self) -> None:
        self.refresh_history()
        self.set_interval(2, self.refresh_history)

    def on_resize(self) -> None:
        if self.is_mounted:
            self.call_after_refresh(self.refresh_history)

    def refresh_history(self) -> None:
        widget = self.query_one("#history-content", Static)
        # The content widget has no measured width on its first render.
        width = (widget.size.width or min(self.app.size.width - 8, 84)) - 22
        widget.update(render_history(self.snapshot(), self.queue_size, width))

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.action_close()

    def action_close(self) -> None:
        self.dismiss()
