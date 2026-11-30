from datetime import datetime, timedelta

from ammb.health import HealthMonitor, HealthStatus


def test_health_monitor_stops_promptly_and_restarts_without_old_worker():
    monitor = HealthMonitor(check_interval=60)
    monitor.start_monitoring()
    original = monitor._monitor_thread
    monitor.stop_monitoring()
    assert not original.is_alive()
    monitor.start_monitoring()
    try:
        assert monitor._monitor_thread is not original
        assert monitor._monitor_thread.is_alive()
        assert not original.is_alive()
    finally:
        monitor.stop_monitoring()


def test_idle_heartbeat_keeps_component_healthy():
    monitor = HealthMonitor(check_interval=0.01)
    monitor.register_component("meshtastic", HealthStatus.HEALTHY)
    monitor.components["meshtastic"].last_check = (
        datetime.now() - timedelta(seconds=10)
    )
    monitor.note_alive("meshtastic")
    monitor._refresh_stale_components()
    health = monitor.get_component_health("meshtastic")
    assert health is not None
    assert health.status == HealthStatus.HEALTHY


def test_missing_heartbeat_marks_component_degraded():
    monitor = HealthMonitor(check_interval=0.01)
    monitor.register_component("meshtastic", HealthStatus.HEALTHY)
    monitor.components["meshtastic"].last_check = (
        datetime.now() - timedelta(seconds=10)
    )
    monitor._refresh_stale_components()
    health = monitor.get_component_health("meshtastic")
    assert health is not None
    assert health.status == HealthStatus.DEGRADED
    assert "stale" in health.message
