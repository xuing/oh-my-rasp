#!/usr/bin/env python3
"""Install or update this user's loopback dashboard service. Pass server.py options as arguments."""

import os
from pathlib import Path
import subprocess
import sys


def quote(value):
    if any(ch in value for ch in "\n\r\x00"):
        raise ValueError("invalid service argument")
    return (
        '"'
        + value.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("%", "%%")
        .replace("$", "$$")
        + '"'
    )


if __name__ == "__main__":
    cohort = sys.argv[1:2] == ["--cohort-timer"]
    server = (
        Path(__file__).resolve().with_name("cohort_audit.py" if cohort else "server.py")
    )
    args = [sys.executable, str(server), *(sys.argv[2:] if cohort else sys.argv[1:])]
    env = dict(os.environ)
    env.setdefault("XDG_RUNTIME_DIR", f"/run/user/{os.getuid()}")
    env.setdefault(
        "DBUS_SESSION_BUS_ADDRESS", "unix:path=" + env["XDG_RUNTIME_DIR"] + "/bus"
    )
    directory = (
        Path(env.get("XDG_CONFIG_HOME", Path.home() / ".config")) / "systemd/user"
    )
    execution = "ExecStart=" + " ".join(map(quote, args)) + "\n"
    if cohort:
        import argparse

        parser = argparse.ArgumentParser(
            description="Enable one local offline cohort audit timer"
        )
        from cohort_audit import add_arguments, project_storage

        add_arguments(parser)
        config = parser.parse_args(sys.argv[2:])
        if not config.cohort.is_absolute() or not config.cohort.is_file():
            parser.error("--cohort must name the absolute path to the original cohort")
        project_storage.project_path("candidates", config.candidate)
        directory.mkdir(parents=True, exist_ok=True)
        unit = "ohmyrasp-cohort-audit-" + config.candidate
        (directory / (unit + ".service")).write_text(
            "[Unit]\nDescription=Review sealed OhMyRASP application evidence offline\n"
            "[Service]\nType=oneshot\nUMask=0077\nNice=10\nIOSchedulingClass=best-effort\n"
            "IOSchedulingPriority=7\n" + execution
        )
        name = unit + ".timer"
        (directory / name).write_text(
            "[Unit]\nDescription=Check for changed formal application evidence\n"
            "[Timer]\nOnStartupSec=30s\nOnUnitInactiveSec=2min\nAccuracySec=10s\n"
            "[Install]\nWantedBy=timers.target\n"
        )
    else:
        from server import parse_options

        parse_options(sys.argv[1:], description=__doc__ + " Use --cohort-timer --help for audit timers.")
        directory.mkdir(parents=True, exist_ok=True)
        name = "ohmyrasp-coverage-dashboard.service"
        (directory / name).write_text(
            "[Unit]\nDescription=OhMyRASP local coverage dashboard\n"
            "[Service]\nType=simple\nUMask=0077\n"
            + execution
            + "Restart=on-failure\nRestartSec=15\n[Install]\nWantedBy=default.target\n"
        )
    for command in (["daemon-reload"], ["enable", name], ["restart", name]):
        subprocess.run(["systemctl", "--user", *command], env=env, check=True)
    print(name)
