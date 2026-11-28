from __future__ import annotations

from collections import defaultdict

from fastapi import WebSocket


class ConnectionManager:
    """Tracks live WebSocket connections per user (in-memory, single process)."""

    def __init__(self) -> None:
        self._conns: dict[int, set[WebSocket]] = defaultdict(set)

    async def connect(self, ws: WebSocket, user_id: int) -> bool:
        """Accept the socket. Returns True if this is the user's first connection."""
        await ws.accept()
        first = not self._conns[user_id]
        self._conns[user_id].add(ws)
        return first

    def disconnect(self, ws: WebSocket, user_id: int) -> bool:
        """Returns True if the user has no connections left."""
        conns = self._conns.get(user_id)
        if conns is None:
            return False
        conns.discard(ws)
        if not conns:
            self._conns.pop(user_id, None)
            return True
        return False

    def is_online(self, user_id: int) -> bool:
        return bool(self._conns.get(user_id))

    def online_among(self, ids) -> list[int]:
        return [i for i in ids if self.is_online(i)]

    async def send_to_user(self, user_id: int, payload: dict) -> int:
        sent = 0
        for ws in list(self._conns.get(user_id, ())):
            try:
                await ws.send_json(payload)
                sent += 1
            except Exception:  # noqa: BLE001 - dead socket
                self.disconnect(ws, user_id)
        return sent


manager = ConnectionManager()
