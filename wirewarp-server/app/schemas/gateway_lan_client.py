import uuid
from datetime import datetime

from ipaddress import IPv4Address
from pydantic import BaseModel, field_validator


class EgressOptions(BaseModel):
    egress_exceptions: list[str] | None = None

    @field_validator("egress_exceptions")
    @classmethod
    def validate_exceptions(cls, values):
        if values is None:
            return None
        if len(values) > 32 or len(set(values)) != len(values):
            raise ValueError("Specify up to 32 distinct IPv4 destinations")
        for value in values:
            ip = IPv4Address(value)
            if ip.is_multicast or ip.is_loopback or ip.is_link_local or ip.is_unspecified or int(ip) == 0xffffffff:
                raise ValueError("Use unicast IPv4 destinations")
        return sorted(values)


class DnsRecordRef(BaseModel):
    """One DNS record this LAN client tracks. Stored as JSONB inside
    `dns_record_ids` so we can address it by provider id without
    re-scanning the zone on every egress change. `name` is denormalized
    for UI display; it's the source of truth nowhere except the provider.
    """
    provider: str  # "cloudflare"
    zone_id: str
    record_id: str
    name: str  # FQDN e.g. "lan.example.com"


class GatewayLanClientRead(BaseModel):
    egress_exceptions: list[str] | None = None
    egress_applied: bool | None = None
    id: uuid.UUID
    tunnel_client_id: uuid.UUID
    lan_ip: str
    mac: str | None
    hostname: str | None
    last_seen: datetime
    bytes_recent: int
    egress_attachment_id: uuid.UUID | None
    egress_tunnel_server_ip_id: uuid.UUID | None
    dns_record_ids: list[DnsRecordRef] | None = None
    created_at: datetime

    model_config = {"from_attributes": True}


class GatewayLanClientCreate(EgressOptions):
    """POST body. Manually register a LAN host that hasn't been auto-
    discovered yet (e.g. one that hasn't sent any public-bound traffic
    so conntrack hasn't seen it). Idempotent on (tunnel_client_id, lan_ip)
    — the unique constraint enforces it.

    `egress_tunnel_server_ip_id` is only meaningful when
    `egress_attachment_id` is also set, and must reference an IP held by
    that attachment's tunnel server. The router validates both.
    """
    lan_ip: str
    mac: str | None = None
    hostname: str | None = None
    egress_attachment_id: uuid.UUID | None = None
    egress_tunnel_server_ip_id: uuid.UUID | None = None
    dns_record_ids: list[DnsRecordRef] | None = None


class GatewayLanClientUpdate(EgressOptions):
    """PATCH body. Set egress_attachment_id=null to clear pinning (egress
    falls back to the LAN's default router). Setting
    `egress_tunnel_server_ip_id` to a non-null value drives a per-host
    SNAT rule on the VPS so outbound appears as that specific IP rather
    than the server's primary.

    `hostname` / `mac` overrides win over heartbeat-reported values: once
    set by the operator, the heartbeat upsert won't clobber them. Pass an
    empty string to clear back to auto-discovery.
    """
    egress_attachment_id: uuid.UUID | None = None
    egress_tunnel_server_ip_id: uuid.UUID | None = None
    dns_record_ids: list[DnsRecordRef] | None = None
    hostname: str | None = None
    mac: str | None = None


class HeartbeatLanClient(BaseModel):
    """One entry in the agent's heartbeat `lan_clients` field."""
    lan_ip: str
    mac: str | None = None
    hostname: str | None = None
    bytes_recent: int = 0
