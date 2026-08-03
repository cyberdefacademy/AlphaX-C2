"""Persistence management (cron / systemd / launchd / registry).

All artifacts are tagged with the marker "alphax" so removal is deterministic.
"""
import os
import subprocess
import sys

MARKER = "alphax"


def _cron_lines():
    try:
        out = subprocess.run(["crontab", "-l"], capture_output=True,
                             text=True, timeout=10).stdout
    except Exception:
        out = ""
    return [ln for ln in out.splitlines() if MARKER not in ln]


def _add_cron(command):
    lines = _cron_lines()
    lines.append(f"@reboot {command} # {MARKER}")
    subprocess.run(["crontab", "-"], input="\n".join(lines) + "\n",
                   text=True, timeout=10)


def _remove_cron():
    try:
        subprocess.run(["crontab", "-"],
                       input="\n".join(_cron_lines()) + "\n",
                       text=True, timeout=10)
    except Exception:
        pass


def _add_systemd(command):
    unit = os.path.expanduser("~/.config/systemd/user/alphax.service")
    os.makedirs(os.path.dirname(unit), exist_ok=True)
    with open(unit, "w") as f:
        f.write("[Unit]\nDescription=AlphaX agent\n\n"
                "[Service]\nExecStart=%s\nRestart=always\n\n"
                "[Install]\nWantedBy=default.target\n" % command)
    for argv in (["systemctl", "--user", "daemon-reload"],
                 ["systemctl", "--user", "enable", "alphax.service"],
                 ["systemctl", "--user", "start", "alphax.service"]):
        subprocess.run(argv, capture_output=True, timeout=10)


def _remove_systemd():
    try:
        for argv in (["systemctl", "--user", "stop", "alphax.service"],
                     ["systemctl", "--user", "disable", "alphax.service"]):
            subprocess.run(argv, capture_output=True, timeout=10)
    except Exception:
        pass
    unit = os.path.expanduser("~/.config/systemd/user/alphax.service")
    try:
        if os.path.exists(unit):
            os.remove(unit)
    except Exception:
        pass


def _add_launchd(command):
    plist = os.path.expanduser("~/Library/LaunchAgents/com.alphax.agent.plist")
    os.makedirs(os.path.dirname(plist), exist_ok=True)
    with open(plist, "w") as f:
        f.write(
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
            '"http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
            '<plist version="1.0"><dict>'
            "<key>Label</key><string>com.alphax.agent</string>"
            "<key>ProgramArguments</key><array>"
            "<string>/bin/bash</string><string>-c</string>"
            f"<string>{command}</string></array>"
            "<key>RunAtLoad</key><true/>"
            "</dict></plist>\n")
    subprocess.run(["launchctl", "load", plist], capture_output=True, timeout=10)


def _remove_launchd():
    plist = os.path.expanduser("~/Library/LaunchAgents/com.alphax.agent.plist")
    try:
        if os.path.exists(plist):
            subprocess.run(["launchctl", "unload", plist],
                           capture_output=True, timeout=10)
            os.remove(plist)
    except Exception:
        pass


def _add_registry(command):
    try:
        import winreg
        key = winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            0, winreg.KEY_SET_VALUE)
        winreg.SetValueEx(key, "AlphaX", 0, winreg.REG_SZ, command)
        winreg.CloseKey(key)
        return None
    except Exception as e:
        return f"registry persistence failed: {e}"


def _remove_registry():
    if sys.platform != "win32":
        return
    try:
        import winreg
        key = winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            0, winreg.KEY_SET_VALUE)
        try:
            winreg.DeleteValue(key, "AlphaX")
        except FileNotFoundError:
            pass
        winreg.CloseKey(key)
    except Exception:
        pass


def manage(args):
    """args: {action: add|remove, method?, command?}"""
    action = args.get("action", "add")
    if action == "remove":
        remove_all()
        return "success", {"removed": True}, None

    command = args.get("command", "")
    if not command:
        return "error", None, "command required for persistence"
    method = (args.get("method") or "").lower()

    if sys.platform == "win32" or method == "registry":
        err = _add_registry(command)
        return ("error", None, err) if err else ("success", {"method": "registry"}, None)
    if sys.platform == "darwin":
        _add_launchd(command)
        return "success", {"method": "launchd"}, None
    if method == "systemd":
        _add_systemd(command)
        return "success", {"method": "systemd"}, None
    _add_cron(command)
    return "success", {"method": "cron"}, None


def remove_all():
    _remove_cron()
    _remove_systemd()
    _remove_launchd()
    _remove_registry()
