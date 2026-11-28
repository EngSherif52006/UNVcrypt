import pytest
from starlette.websockets import WebSocketDisconnect


def recv(ws, kind):
    while True:
        m = ws.receive_json()
        if m["type"] == kind:
            return m


def test_unauthenticated_websocket_is_rejected(client):
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect("/ws"):
            pass


def test_foreign_origin_is_rejected(pair):
    with pytest.raises(WebSocketDisconnect):
        with pair["s"].websocket_connect("/ws", headers={"origin": "https://evil.example"}):
            pass


def test_realtime_delivery_and_status(pair):
    cid = pair["cid"]
    with pair["s"].websocket_connect("/ws") as ws_s, pair["p"].websocket_connect("/ws") as ws_p:
        assert recv(ws_s, "ready")["user_id"] == pair["su"]["id"]
        assert recv(ws_p, "ready")["online"] == [pair["su"]["id"]]
        assert recv(ws_s, "presence")["online"] is True

        ws_s.send_json({"type": "send", "conversation_id": cid, "mode": "server", "content": "live!", "temp_id": "t1"})
        got = recv(ws_p, "item")
        assert got["item"]["content"] == "live!" and got["sender_name"]
        ack = recv(ws_s, "ack")
        assert ack["temp_id"] == "t1" and ack["item"]["status"] == "delivered"

        ws_p.send_json({"type": "read", "conversation_id": cid})
        st = recv(ws_s, "status")
        assert st["status"] == "read" and st["message_ids"] == [got["item"]["id"]]


def test_offline_message_becomes_delivered_on_connect(pair):
    cid = pair["cid"]
    item = pair["s"].post("/api/messages", json={"conversation_id": cid, "content": "later"}).json()
    assert item["status"] == "sent"
    with pair["s"].websocket_connect("/ws") as ws_s:
        recv(ws_s, "ready")
        with pair["p"].websocket_connect("/ws"):
            st = recv(ws_s, "status")
            assert st["status"] == "delivered" and st["message_ids"] == [item["id"]]


def test_websocket_rejects_bad_input_and_outsiders(pair, make_user):
    outsider, _ = make_user("eve", "student")
    with pair["s"].websocket_connect("/ws") as ws:
        recv(ws, "ready")
        ws.send_text("not json")
        assert recv(ws, "error")["detail"] == "Invalid JSON"
        ws.send_json({"type": "send", "conversation_id": pair["cid"], "mode": "e2e", "temp_id": "x"})
        assert recv(ws, "error")["temp_id"] == "x"
        ws.send_json({"type": "bogus"})
        assert recv(ws, "error")
    with outsider.websocket_connect("/ws") as ws:
        recv(ws, "ready")
        ws.send_json({"type": "send", "conversation_id": pair["cid"], "mode": "server", "content": "intrude"})
        assert "not part" in recv(ws, "error")["detail"]
