# C# / .NET implant (implants/cs/)

Status: **not shipped in this build** — intentionally excluded.

The `load_assembly` task is registered in the protocol and returns an explicit
"capability excluded from this build" error on every implant. Reasons:

- In-memory .NET assembly execution (execute-assembly style) is a
  malware-grade AV/EDR evasion primitive.
- The Python + PowerShell implants already cover the operational task set
  (cmd_exec, script/PS execution, file transfer, persistence, screenshot,
  SOCKS pivot).

If an authorized engagement genuinely requires a compiled in-process loader,
this directory is the designated home for it. Required interface contract:

- Beacon protocol: identical JSON-over-HTTPS + mTLS envelope as
  `implants/py/python_implant.py` (AES-256-GCM, JWT rotation).
- Tasks to support: `cmd_exec`, `file_download`, `file_upload`, `self_destruct`.
- Build: `dotnet publish -c Release -r win-x64 --self-contained false`
  targeting .NET 8, producing a single DLL/EXE drop.
