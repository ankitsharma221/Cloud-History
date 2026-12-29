"""The "Who is knocking?" check: who still tries to use a server after its network was cut?

During quarantine the server keeps running behind a deny-all security group, and VPC Flow Logs record
every attempt to reach it. An attempt counts as a knock when the server's old firewall rules would have
let it in. Attempts the old rules refused anyway, such as most internet scans, are only counted.

The check never reports "quiet" without proof: the watch period must be over and the logs must cover it.
"""

import re
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address, ip_network
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple

from pydantic import BaseModel, Field

from engine.models import Knock, KnockReport, KnockStatus

# Flow log start times can be up to 60 seconds off, so the first minute after isolation is not trusted.
CLOCK_MARGIN = timedelta(seconds=60)
# Flow logs arrive with a delay, so the newest hour is not expected to be there yet.
DELIVERY_DELAY = timedelta(hours=1)
# Share of the watched hours that must have a flow log record before "quiet" can be claimed.
MIN_LOG_COVERAGE = 0.9

# Client programs normally use ports from here up; services listen below.
FIRST_CLIENT_PORT = 32768

REQUIRED_FIELDS = {"srcaddr", "dstaddr", "srcport", "dstport", "protocol", "start", "end", "action", "log-status"}

INTERNAL_NETWORKS = [
    ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7")
]
PROTOCOL_NUMBERS = {"icmp": 1, "tcp": 6, "udp": 17, "icmpv6": 58}
PROTOCOL_NAMES = {number: name.upper() for name, number in PROTOCOL_NUMBERS.items()}
SERVICE_NAMES = {
    22: "SSH", 25: "Email", 80: "HTTP", 443: "HTTPS", 1433: "SQL Server", 2049: "File share (NFS)",
    3306: "MySQL", 3389: "Remote Desktop", 5432: "PostgreSQL", 6379: "Redis", 27017: "MongoDB",
}


class FlowRecord(BaseModel):
    """One VPC Flow Log line."""
    start: datetime
    end: datetime
    log_status: str
    src: str = ""
    dst: str = ""
    src_port: int = 0
    dst_port: int = 0
    protocol: int = 0
    accepted: bool = False


class Source(BaseModel):
    """What we know about an address that tried to connect."""
    name: str
    group_ids: List[str] = Field(default_factory=list)


def log_fields(log_format: str) -> List[str]:
    """Field names of a flow log format such as "${version} ${srcaddr} ..."."""
    return re.findall(r"\$\{([\w-]+)\}", log_format)


def parse_record(line: str, fields: List[str]) -> Optional[FlowRecord]:
    """Read one flow log line, or None if the line does not match the format."""
    values = line.split()
    if len(values) != len(fields):
        return None
    row = dict(zip(fields, values))
    try:
        times = {
            "start": datetime.fromtimestamp(int(row["start"]), tz=timezone.utc),
            "end": datetime.fromtimestamp(int(row["end"]), tz=timezone.utc),
        }
        if row["log-status"] != "OK":
            return FlowRecord(log_status=row["log-status"], **times)
        return FlowRecord(
            log_status="OK", src=row["srcaddr"], dst=row["dstaddr"], src_port=int(row["srcport"]),
            dst_port=int(row["dstport"]), protocol=int(row["protocol"]), accepted=row["action"] == "ACCEPT", **times,
        )
    except (KeyError, ValueError):
        return None


def is_internal(address: str) -> bool:
    """True for addresses inside a private network, False for the public internet."""
    ip = ip_address(address)
    return any(ip in network for network in INTERNAL_NETWORKS if network.version == ip.version)


def _rule_allows(rule: Dict[str, Any], address: str, source: Optional[Source], port: int, protocol: int) -> bool:
    name = str(rule.get("IpProtocol", "-1"))
    if name != "-1":
        if str(PROTOCOL_NUMBERS.get(name, name)) != str(protocol):
            return False
        if protocol in (6, 17) and not rule.get("FromPort", 0) <= port <= rule.get("ToPort", 65535):
            return False

    ip = ip_address(address)
    ranges = [r["CidrIp"] for r in rule.get("IpRanges", [])] + [r["CidrIpv6"] for r in rule.get("Ipv6Ranges", [])]
    if any(ip in ip_network(r, strict=False) for r in ranges if ip_network(r, strict=False).version == ip.version):
        return True
    if rule.get("PrefixListIds"):
        return True  # The list's addresses are not known here, so the attempt counts.
    groups = {pair.get("GroupId") for pair in rule.get("UserIdGroupPairs", [])}
    if not groups:
        return False
    if source is None:
        # The caller's groups are unknown, so the attempt counts if it can come from inside the network.
        # IPv6 addresses inside a network look like internet addresses, so those always count.
        return is_internal(address) or ip.version == 6
    return bool(groups & set(source.group_ids))


def service_name(port: int, protocol: int) -> str:
    protocol_name = PROTOCOL_NAMES.get(protocol, f"protocol {protocol}")
    if protocol not in (6, 17):
        return "Ping" if protocol in (1, 58) else protocol_name
    known = SERVICE_NAMES.get(port)
    return f"{known} (port {port})" if known else f"{protocol_name} port {port}"


def _coverage(records: Iterable[FlowRecord], since: datetime, now: datetime) -> Optional[float]:
    """Share of the watched hours that AWS really logged. None when it is too early to tell."""
    hours = int((now - DELIVERY_DELAY - since).total_seconds() // 3600)
    if hours < 1:
        return None
    seen: Set[int] = set()
    for r in records:
        if r.log_status == "SKIPDATA":
            continue
        first = int((r.start - since).total_seconds() // 3600)
        last = int((r.end - since).total_seconds() // 3600)
        seen.update(h for h in range(first, last + 1) if 0 <= h < hours)
    return len(seen) / hours


def _plural(count: int, word: str, ending: str = "s") -> str:
    return f"{count} {word}" if count == 1 else f"{count} {word}{ending}"


def unknown_report(resource_id: str, reason: str, simulated: bool = False) -> KnockReport:
    return KnockReport(resource_id=resource_id, status=KnockStatus.UNKNOWN, explanation=reason, simulated=simulated)


def analyse_knocks(
    resource_id: str,
    records: List[FlowRecord],
    server_ips: List[str],
    old_rules: List[Dict[str, Any]],
    isolated_at: datetime,
    watch_until: datetime,
    now: datetime,
    find_sources: Callable[[Set[str]], Dict[str, Source]],
    log_was_cut_short: bool = False,
    simulated: bool = False,
) -> KnockReport:
    """Turn flow log records into an answer to "does anyone still need this server?"."""
    since = isolated_at + CLOCK_MARGIN
    records = [r for r in records if r.start >= since]
    traffic = [r for r in records if r.log_status == "OK"]
    server = set(server_ips)

    peers = {r.src if r.src not in server else r.dst for r in traffic}
    sources = find_sources({p for p in peers if is_internal(p)})

    def allowed_before(peer: str, port: int, protocol: int) -> bool:
        return any(_rule_allows(rule, peer, sources.get(peer), port, protocol) for rule in old_rules)

    found: Dict[Tuple[bool, str, int, int], Knock] = {}
    ignored = 0

    def add(r: FlowRecord, peer: str, port: int, incoming: bool) -> None:
        key = (incoming, peer, port, r.protocol)
        knock = found.get(key)
        if knock is None:
            internal = is_internal(peer)
            unnamed = "Unknown address in your network" if internal else "Internet address"
            found[key] = Knock(
                address=peer, name=sources[peer].name if peer in sources else unnamed, internal=internal,
                service=service_name(port, r.protocol), times_seen=1, first_seen=r.start, last_seen=r.end,
                still_connected=r.accepted,
            )
            return
        knock.times_seen += 1
        knock.first_seen = min(knock.first_seen, r.start)
        knock.last_seen = max(knock.last_seen, r.end)
        knock.still_connected = knock.still_connected or r.accepted

    for r in traffic:
        if r.src in server:
            # A late answer to a visitor is not the server calling out.
            answer = r.src_port < FIRST_CLIENT_PORT <= r.dst_port and allowed_before(r.dst, r.src_port, r.protocol)
            if not answer:
                add(r, r.dst, r.dst_port, incoming=False)
        elif allowed_before(r.src, r.dst_port, r.protocol):
            if not r.accepted and r.src_port < 1024 and r.dst_port >= FIRST_CLIENT_PORT:
                ignored += 1  # A late answer to a call the server made before it was isolated.
            else:
                add(r, r.src, r.dst_port, incoming=True)
        elif r.accepted:
            # The old rules did not let this in, so it answers a connection the server opened itself.
            add(r, r.src, r.src_port, incoming=False)
        else:
            ignored += 1

    def newest_first(incoming: bool) -> List[Knock]:
        return sorted((k for (i, *_), k in found.items() if i == incoming), key=lambda k: k.last_seen, reverse=True)

    visitors, calls_out = newest_first(True), newest_first(False)
    inside_calls = [k for k in calls_out if k.internal]
    outside_calls = [k for k in calls_out if not k.internal]
    coverage = _coverage(records, since, now)
    watched = min(now, watch_until) - isolated_at
    planned_days = max(1, round((watch_until - isolated_at).total_seconds() / 86400))

    notes: List[str] = []
    if any(k.still_connected for k in found.values()):
        notes.append("Some connections were open before the network was cut. AWS keeps those working until they close.")
    if any(not k.internal for k in visitors):
        notes.append("An internet address can be a real user or an automatic scanner. The logs cannot tell which.")
    if outside_calls:
        notes.append(
            f"The server itself tried to reach {_plural(len(outside_calls), 'internet service')}. "
            "This can be normal system updates or real work, so ask the owner."
        )
    if any(r.log_status == "SKIPDATA" for r in records):
        notes.append("AWS skipped some log records, so a few attempts may be missing.")

    if visitors or inside_calls:
        status = KnockStatus.KNOCKS_FOUND
        parts = []
        if visitors:
            parts.append(f"{_plural(len({k.address for k in visitors}), 'address', 'es')} still tried to use this server.")
        if inside_calls:
            parts.append(f"The server still tried to reach {_plural(len(inside_calls), 'service')} in your network.")
        explanation = " ".join(parts) + " Ask the owners before you stop it."
    elif log_was_cut_short:
        status = KnockStatus.UNKNOWN
        explanation = "There are too many log records to read them all, so a knock may have been missed."
    elif coverage is not None and coverage < MIN_LOG_COVERAGE:
        status = KnockStatus.UNKNOWN
        explanation = (
            f"The network logs cover only {coverage:.0%} of the time since the network was cut, "
            "so a knock may have been missed."
        )
    elif now < watch_until or coverage is None:
        status = KnockStatus.WATCHING
        explanation = f"No knocks so far. This is day {watched.days + 1} of {planned_days}."
    else:
        status = KnockStatus.QUIET
        explanation = (
            f"Nobody tried to use this server for {_plural(planned_days, 'day')}. "
            "Something that runs less often than that can still be missed."
        )

    return KnockReport(
        resource_id=resource_id, status=status, explanation=explanation, visitors=visitors, calls_out=calls_out,
        ignored_attempts=ignored, log_coverage=coverage, watched_from=isolated_at, notes=notes, simulated=simulated,
    )
