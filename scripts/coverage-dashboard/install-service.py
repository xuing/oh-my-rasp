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
    server = Path(__file__).resolve().with_name("server.py")
    args = [sys.executable, str(server), *sys.argv[1:]]
    env = dict(os.environ)
    env.setdefault("XDG_RUNTIME_DIR", f"/run/user/{os.getuid()}")
    env.setdefault(
        "DBUS_SESSION_BUS_ADDRESS", "unix:path=" + env["XDG_RUNTIME_DIR"] + "/bus"
    )
    directory = (
        Path(env.get("XDG_CONFIG_HOME", Path.home() / ".config")) / "systemd/user"
    )
    directory.mkdir(parents=True, exist_ok=True)
    name = "ohmyrasp-coverage-dashboard.service"
    (directory / name).write_text(
        "[Unit]\nDescription=OhMyRASP local coverage dashboard\n"
        "[Service]\nType=simple\nUMask=0077\nExecStart="
        + " ".join(map(quote, args))
        + "\n"
        "Restart=on-failure\nRestartSec=15\n[Install]\nWantedBy=default.target\n"
    )
    for command in (["daemon-reload"], ["enable", name], ["restart", name]):
        subprocess.run(["systemctl", "--user", *command], env=env, check=True)
    print(name)
