import pytest

from app.models.gateway_lan_client import GatewayLanClient
from app.websocket.handlers import handle_heartbeat

pytestmark = pytest.mark.asyncio


async def test_exceptions_preserve_pin_and_verify_heartbeat(client, db, factories, fake_manager):
    gateway = await factories.make_client(db)
    server = await factories.make_server(db)
    att = await factories.make_attachment(db, client=gateway, server=server, route_table_id=100)
    host = GatewayLanClient(tunnel_client_id=gateway.id, lan_ip="192.168.1.111", egress_attachment_id=att.id)
    db.add(host)
    await db.commit()
    fake_manager.online.add(str(gateway.agent_id))
    url = f"/api/tunnel-clients/{gateway.id}/lan-clients/{host.id}"
    exceptions = ["10.50.30.53"]
    result = await client.patch(url, json={"egress_exceptions": exceptions})
    assert result.status_code == 200, result.text
    assert result.json()["egress_attachment_id"] == str(att.id)
    assert result.json()["egress_applied"] is None
    pin = {"route_table_id": 100, "wg_interface": att.wg_interface, "exceptions": exceptions}
    assert fake_manager.sent[-1]["message"]["params"] == {"lan_ip": host.lan_ip, **pin}
    await db.refresh(host)
    for reported, expected in (({}, False), ({host.lan_ip: pin}, True)):
        fake_manager.sent.clear()
        await handle_heartbeat(str(gateway.agent_id), {"lan_clients": [], "lan_egress": reported}, db)
        await db.refresh(host)
        assert host.egress_applied is expected
        if expected:
            assert not fake_manager.sent
        else:
            assert fake_manager.sent[-1]["message"]["params"] == {"lan_ip": host.lan_ip, **pin}

    result = await client.patch(url, json={"egress_attachment_id": None})
    assert result.status_code == 200
    assert result.json()["egress_exceptions"] is None
    assert result.json()["egress_applied"] is None
    assert fake_manager.sent[-1]["message"]["params"]["route_table_id"] == 0
    assert (await client.patch(url, json={"egress_exceptions": exceptions})).status_code == 400


@pytest.mark.parametrize("values", [["10.0.0.0/8"], ["::1"], ["127.0.0.1"], ["10.0.0.1"] * 2])
async def test_reject_invalid_egress_exceptions(client, db, factories, values):
    gateway = await factories.make_client(db)
    result = await client.post(f"/api/tunnel-clients/{gateway.id}/lan-clients",
                               json={"lan_ip": "192.168.1.99", "egress_exceptions": values})
    assert result.status_code == 422


async def test_delivery_loss_never_reports_applied(client, db, factories, fake_manager, monkeypatch):
    gateway = await factories.make_client(db)
    server = await factories.make_server(db)
    att = await factories.make_attachment(db, client=gateway, server=server)
    fake_manager.online.add(str(gateway.agent_id))

    async def lost(agent_id, message):
        return False

    monkeypatch.setattr(fake_manager, "send", lost)
    url = f"/api/tunnel-clients/{gateway.id}/lan-clients"
    result = await client.post(url, json={"lan_ip": "192.168.1.12", "egress_attachment_id": str(att.id)})
    assert result.status_code == 503
    assert (await client.get(url)).json()[0]["egress_applied"] is None


async def test_expired_pin_clear_is_retried(db, factories, fake_manager):
    gateway = await factories.make_client(db)
    fake_manager.online.add(str(gateway.agent_id))
    await handle_heartbeat(str(gateway.agent_id), {
        "lan_clients": [], "lan_egress": {"192.168.1.20": {"route_table_id": 100, "wg_interface": "wg0"}},
    }, db)
    assert fake_manager.sent[-1]["message"]["params"] == {"lan_ip": "192.168.1.20", "route_table_id": 0}


async def test_gateway_change_preserves_pin_scope(client, db, factories):
    gateway = await factories.make_client(db)
    server = await factories.make_server(db)
    att = await factories.make_attachment(db, client=gateway, server=server)
    db.add(GatewayLanClient(tunnel_client_id=gateway.id, lan_ip="192.168.1.12", egress_attachment_id=att.id))
    await db.commit()
    result = await client.patch(f"/api/tunnel-clients/{gateway.id}", json={"lan_ip": "192.168.1.12"})
    assert result.status_code == 409
    assert "Clear the egress pin" in result.text
