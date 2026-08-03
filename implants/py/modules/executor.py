"""Command/script execution and screenshot task handlers."""
import asyncio
import base64
import contextlib
import io
import subprocess
import sys


async def cmd(command, timeout=120, shell=True):
    """Run a shell command, capture stdout/stderr and rc."""
    if not command or not command.strip():
        return "error", None, "empty command"
    try:
        proc = await asyncio.create_subprocess_shell(
            command, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        out, err = await asyncio.wait_for(proc.communicate(), timeout)
        return "success", {
            "rc": proc.returncode,
            "stdout": out.decode(errors="replace")[:200000],
            "stderr": err.decode(errors="replace")[:200000],
        }, None
    except asyncio.TimeoutError:
        return "error", None, f"command timed out after {timeout}s"
    except Exception as e:
        return "error", None, f"{type(e).__name__}: {e}"


async def run_script(script, lang="python"):
    """Execute a Python/PowerShell/shell script."""
    if not script:
        return "error", None, "empty script"
    lang = (lang or "python").lower()
    if lang in ("python", "py"):
        buf = io.StringIO()
        try:
            with contextlib.redirect_stdout(buf):
                exec(compile(script, "<alphax>", "exec"),
                     {"__name__": "__alphax__", "__builtins__": __builtins__})
            return "success", {"stdout": buf.getvalue()[:200000]}, None
        except Exception as e:
            return "error", None, f"{type(e).__name__}: {e}"
    if lang in ("powershell", "ps1"):
        b64 = base64.b64encode(script.encode("utf-16-le")).decode()
        return await cmd(
            f"powershell -NoProfile -ExecutionPolicy Bypass -EncodedCommand {b64}",
            timeout=300)
    # default: shell
    return await cmd(script, timeout=300)


async def screenshot():
    """Capture the desktop. Windows: Pillow ImageGrab; Linux: ImageMagick/scrot."""
    try:
        from PIL import ImageGrab
        img = ImageGrab.grab()
        data = io.BytesIO()
        img.save(data, format="PNG")
        return "success", {
            "size": len(data.getvalue()),
            "png_b64": base64.b64encode(data.getvalue()).decode(),
        }, None
    except Exception:
        pass
    candidates = (["import", "-window", "root", "png:-"],
                  ["scrot", "-o", "-"])
    for argv in candidates:
        try:
            proc = await asyncio.create_subprocess_exec(
                *argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            out, _ = await asyncio.wait_for(proc.communicate(), 30)
            if proc.returncode == 0 and out:
                return "success", {
                    "size": len(out),
                    "png_b64": base64.b64encode(out).decode(),
                }, None
        except Exception:
            continue
    return "error", None, \
        "no screenshot backend (Pillow, ImageMagick `import`, or `scrot`)"


async def elevate(args):
    """Basic privilege elevation: sudo with supplied password (Linux)."""
    method = (args.get("method") or "sudo").lower()
    if method == "sudo":
        cmdline = (f'echo {args.get("password", "")} | '
                   f'sudo -S -p "" {args.get("command", "id")}')
        return await cmd(cmdline, timeout=60)
    return "error", None, f"elevate method not supported: {method}"
