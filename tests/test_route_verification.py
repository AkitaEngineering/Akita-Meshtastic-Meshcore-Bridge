from ammb.route_verification import TO_EXTERNAL, TO_MESHTASTIC, RouteVerification


def test_handoff_and_independent_confirmation_are_separate():
    verification = RouteVerification()
    verification.start(1, 2)
    outbound, inbound = verification.snapshot().legs

    verification.receive(TO_MESHTASTIC, outbound.code, 2)
    verification.handoff(TO_MESHTASTIC, outbound.code, 1)
    assert verification.snapshot().legs == (outbound, inbound)

    verification.receive(TO_EXTERNAL, outbound.code, 0)
    verification.handoff(TO_EXTERNAL, outbound.code, 2)
    rejected, _ = verification.snapshot().legs
    assert rejected.arrived_channel == 0
    assert "expects channel 1" in rejected.issue
    assert rejected.handed_off_at is None

    verification.receive(TO_EXTERNAL, outbound.code, 1)
    verification.record_issue(TO_EXTERNAL, "unrelated text", "Queue full")
    verification.handoff(TO_EXTERNAL, outbound.code, 3)
    assert "yet to hand off" in verification.confirm(outbound.code)
    assert verification.snapshot().legs[0].issue is None

    verification.handoff(TO_EXTERNAL, outbound.code, 2)
    assert verification.snapshot().legs[0].handed_off_at is not None
    assert verification.snapshot().legs[0].confirmed_at is None
    verification.confirm(outbound.code.lower())
    assert verification.snapshot().legs[0].confirmed_at is not None
    assert verification.snapshot().legs[1].confirmed_at is None


def test_expired_and_replaced_codes_cannot_confirm_reception(monkeypatch):
    now = 50
    monkeypatch.setattr("ammb.route_verification.monotonic", lambda: now)
    verification = RouteVerification(duration_seconds=20)
    verification.start(0, None)
    _, inbound = verification.snapshot().legs
    verification.receive(TO_MESHTASTIC, f"Relay: {inbound.code}", None)
    verification.handoff(TO_MESHTASTIC, f"Relay: {inbound.code}", 0)
    assert verification.snapshot().legs[1].handed_off_at is not None

    now = 70
    assert verification.snapshot().seconds_remaining == 0
    assert "expired" in verification.confirm(inbound.code)
    assert verification.snapshot().legs[1].confirmed_at is None

    verification.start(0, None)
    verification.receive(TO_MESHTASTIC, inbound.code, None)
    assert verification.snapshot().legs[1].arrived_at is None
