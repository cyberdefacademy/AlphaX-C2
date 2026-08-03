"""Server-side task creation helpers (shared by operator CLI and Web UI)."""
import math
import os


def issue_task(db, cfg, implant_id, type_, args=None):
    """Create a task row; for file_upload, register the deliver transfer and
    bake transfer_id/chunks_total into the task args so the implant can pull
    chunks from /upload."""
    args = dict(args or {})
    if type_ == "file_upload":
        src = args.get("source_path") or args.get("path")
        if not src or not os.path.isfile(src):
            raise ValueError("file_upload requires an existing source_path")
        size = os.path.getsize(src)
        chunks = max(1, math.ceil(size / cfg["chunk_size"]))
        tid = db.start_transfer(
            implant_id, "deliver", os.path.basename(src), src, size,
            None, chunks)
        args["transfer_id"] = tid
        args["chunks_total"] = chunks
        args.pop("source_path", None)
        if not args.get("dest_path"):
            base = os.path.basename(src)
            args["dest_path"] = (os.path.join("C:\\Windows\\Temp", base)
                                 if os.name == "nt" else "/tmp/" + base)
    return db.create_task(implant_id, type_, args)
