"""WebSocket tunnel manager.

Implants hold a persistent WSS connection used for the SOCKS5 pivot and any
future streaming channels. Each channel id maps to a SocksChannel owned by the
SOCKS5 listener.
"""
import json
import logging

from . import crypto


class WsManager:
    def __init__(self, db, jwt_secret):
        self.db = db
        self.jwt_secret = jwt_secret
        self.conns = {}        # identity -> websocket
        self.channels = {}     # channel_id -> SocksChannel
        self.log = logging.getLogger("alphax")

    def is_online(self, ident):
        return ident in self.conns

    async def register(self, ident, ws):
        old = self.conns.get(ident)
        if old is not None:
            try:
                await old.close(code=4001, message=b"replaced")
            except Exception:
                pass
        self.conns[ident] = ws

    async def send(self, ident, obj):
        ws = self.conns.get(ident)
        if ws is None:
            return False
        try:
            await ws.send_str(json.dumps(obj, separators=(",", ":")))
            return True
        except Exception as e:
            self.log.debug("ws send to %s failed: %s", ident, e)
            return False

    async def dispatch(self, ident, obj):
        """Handle tunnel messages from an implant."""
        mtype = obj.get("type")
        cid = obj.get("channel")
        if mtype == "connected":
            ch = self.channels.get(cid)
            if ch:
                await ch.queue.put({"ok": bool(obj.get("ok")), "err": obj.get("err")})
        elif mtype == "data":
            ch = self.channels.get(cid)
            if ch and ch.writer is not None:
                try:
                    ch.writer.write(crypto.b64d(obj.get("data", "")))
                    await ch.writer.drain()
                except Exception:
                    pass
        elif mtype == "close":
            ch = self.channels.pop(cid, None)
            if ch and ch.writer is not None:
                try:
                    ch.writer.close()
                except Exception:
                    pass
