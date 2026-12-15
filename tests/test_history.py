import json
import os
import stat

from ammb.history import BridgeHistory, history_minute, read_history
from ammb.route_verification import TO_EXTERNAL, TO_MESHTASTIC
from ammb.routing import RoutingActivity
from run_bridge_tui import main


def test_history_tracks_queue_peaks_and_groups_routing_events(monkeypatch):
    now = 10_000.0
    monkeypatch.setattr("ammb.history.time.time", lambda: now)
    history = BridgeHistory()
    activity = RoutingActivity(history)
    activity.record_received(TO_EXTERNAL)
    activity.record_received(TO_MESHTASTIC)
    activity.record_forward(TO_EXTERNAL, text="private message")
    activity.record_issue(TO_MESHTASTIC, "Skipped", "Channel mismatch", text="private message", category="filtered")
    activity.record_issue(TO_MESHTASTIC, "Skipped", "Channel mismatch", text="private message", category="filtered")
    activity.record_link("Serial link", True)
    activity.record_link("Serial link", False)
    activity.record_link("Serial link", False)
    activity.record_link("Serial link", True)
    history.sample_queues(3, 0)
    history.sample_queues(1, 7)

    snapshot = history.snapshot()
    assert len(snapshot.samples) == 1
    bucket = snapshot.samples[0]
    assert bucket.minute == history_minute(now)
    assert (bucket.peak_to_external, bucket.peak_to_meshtastic) == (3, 7)
    assert bucket.counts == {
        "received_to_external": 1, "received_to_meshtastic": 1, "forwarded_to_external": 1, "filtered": 2,
    }
    assert [event.detail for event in snapshot.events] == [
        "To Meshtastic · Channel mismatch", "Serial link connected",
        "Serial link disconnected", "Serial link reconnected",
    ]
    assert "private message" not in repr(snapshot)

    now += 3600
    history.sample_queues(0, 0)
    assert len(history.snapshot().samples) == 1
    assert history.snapshot().samples[0].minute == history_minute(now)
    assert not history.snapshot().events


def test_history_recovers_retained_samples_and_prunes_expired_rows(tmp_path, monkeypatch):
    now = 10_000.0
    monkeypatch.setattr("ammb.history.time.time", lambda: now)
    database = tmp_path / "ammb-history.sqlite3"
    first = BridgeHistory(str(database), retention_hours=1)
    first.start()
    first.count("received_to_external")
    first.sample_queues(6, 2)
    first.stop(1, 2)

    restarted = BridgeHistory(str(database), retention_hours=1)
    restarted.start()
    restarted.count("received_to_external")
    restarted.sample_queues(2, 4)
    restarted.stop(2, 4)
    bucket, = restarted.snapshot().samples
    assert (bucket.peak_to_external, bucket.peak_to_meshtastic) == (6, 4)
    assert bucket.counts["received_to_external"] == 2
    assert stat.S_IMODE(database.stat().st_mode) == 0o600

    persisted = read_history(database, 120)
    assert persisted.samples == (bucket,)
    assert [event.detail for event in persisted.events] == ["Bridge started", "Bridge stopped"] * 2

    now += 3660
    cleanup = BridgeHistory(str(database), retention_hours=1)
    cleanup.start()
    cleanup.stop(0, 0)
    assert [sample.minute for sample in read_history(database, 120).samples] == [history_minute(now)]


def test_headless_history_export_reads_a_config_relative_database(tmp_path, capsys):
    path = tmp_path / "ammb-history.sqlite3"
    history = BridgeHistory(str(path))
    history.start()
    history.record_link("MQTT broker", True)
    history.count("forwarded_to_meshtastic")
    history.stop(1, 0)

    config = tmp_path / "bridge.ini"
    config.write_text("[DEFAULT]\nHISTORY_DB_FILE = ammb-history.sqlite3\n", encoding="utf-8")

    assert main(["--config", str(config), "--history", "24"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["samples"][0]["counts"] == {"forwarded_to_meshtastic": 1}
    assert any(event["detail"] == "MQTT broker connected" for event in data["events"])


def test_unwritable_history_keeps_recording_in_memory(tmp_path, caplog):
    path = tmp_path / "not-a-database"
    os.mkfifo(path)
    history = BridgeHistory(str(path))
    history.start()
    history.count("received_to_external")
    history.sample_queues(2, 0)

    assert history.snapshot().samples[0].counts["received_to_external"] == 1
    assert "Unable to save bridge history" in caplog.text
