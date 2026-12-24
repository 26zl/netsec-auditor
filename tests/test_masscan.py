"""Tests for the masscan output parser."""

from __future__ import annotations

from netsec_auditor.discovery.masscan import masscan_available, parse_masscan_list


def test_parse_masscan_list() -> None:
    text = (
        "#masscan\n"
        "open tcp 80 192.168.1.1 1700000000\n"
        "open tcp 443 192.168.1.1 1700000000\n"
        "open tcp 22 192.168.1.50 1700000000\n"
        "# end\n"
    )
    assert parse_masscan_list(text) == ["192.168.1.1", "192.168.1.50"]


def test_parse_masscan_empty_and_garbage() -> None:
    assert parse_masscan_list("") == []
    assert parse_masscan_list("garbage line\n#comment\n") == []


def test_masscan_available_returns_bool() -> None:
    assert isinstance(masscan_available(), bool)


async def test_cancelling_masscan_kills_the_child(monkeypatch) -> None:
    import asyncio
    import contextlib
    import sys

    from netsec_auditor.discovery import masscan

    spawned: list[asyncio.subprocess.Process] = []
    real_exec = asyncio.create_subprocess_exec

    async def fake_exec(*_args, **kwargs):
        proc = await real_exec(
            sys.executable, "-c", "import time; time.sleep(60)", **kwargs
        )
        spawned.append(proc)
        return proc

    monkeypatch.setattr(masscan, "masscan_available", lambda: True)
    monkeypatch.setattr(masscan.asyncio, "create_subprocess_exec", fake_exec)

    task = asyncio.create_task(masscan.masscan_discover(["10.0.0.0/30"], ports="80"))
    while not spawned:
        await asyncio.sleep(0.01)
    task.cancel()
    with contextlib.suppress(asyncio.CancelledError):
        await task
    await asyncio.wait_for(spawned[0].wait(), 5)
    assert spawned[0].returncode is not None
