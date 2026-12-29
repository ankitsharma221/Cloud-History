"""Runs the "Who is knocking?" check for one quarantine, on AWS or on sample data."""

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from engine.collectors.flow_log_collector import FlowLogCollector, SampleFlowLogs
from engine.knock_check import analyse_knocks, unknown_report
from engine.models import KnockReport
from engine.quarantine_executor import RUNNING_STATES, QuarantineExecutor

NOT_RUNNING = "The server was not running when its network was cut, so nobody can be seen knocking."


def check_live_server(
    resource_id: str, aws_state: Dict[str, Any], watch_until: datetime, region: str,
    executor: Optional[QuarantineExecutor] = None, collector: Optional[FlowLogCollector] = None,
) -> KnockReport:
    """Read the real network logs. Raises LiveDataError or QuarantineError if AWS cannot be read."""
    network = aws_state.get("network")
    if not network:
        return unknown_report(resource_id, "This server was stopped right away, so nobody could be seen knocking.")
    if aws_state["previous"]["instance_state"] not in RUNNING_STATES:
        return unknown_report(resource_id, NOT_RUNNING)
    problem = (executor or QuarantineExecutor(region_name=region)).isolation_problem(resource_id, aws_state)
    if problem:
        return unknown_report(resource_id, problem)

    collector = collector or FlowLogCollector(region)
    flow_log, message = collector.find_flow_log(network)
    if not flow_log:
        return unknown_report(resource_id, message)

    isolated_at = datetime.fromisoformat(network["isolated_at"])
    records, cut_short = collector.read_records(flow_log, network["interface_id"], isolated_at)
    return analyse_knocks(
        resource_id, records, network["ips"], network["old_rules"], isolated_at, watch_until,
        now=datetime.now(timezone.utc), find_sources=lambda ips: collector.find_sources(network["vpc_id"], ips),
        log_was_cut_short=cut_short,
    )


def check_sample_server(
    resource_id: str, server_ip: str, was_running: bool, security_group_ids: List[str], watch_period: timedelta,
) -> KnockReport:
    """Run the same check on sample traffic, as if the network had been cut one watch period ago."""
    if not was_running:
        return unknown_report(resource_id, NOT_RUNNING, simulated=True)
    sample = SampleFlowLogs()
    now = datetime.now(timezone.utc)
    isolated_at = now - watch_period
    return analyse_knocks(
        resource_id, sample.records(resource_id, server_ip, isolated_at, now), [server_ip],
        sample.old_rules(security_group_ids), isolated_at, watch_until=now, now=now,
        find_sources=sample.find_sources, simulated=True,
    )
