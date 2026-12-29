"""Tests for the "Who is knocking?" check. AWS tests run against moto, so no real account is touched."""

import time
from datetime import datetime, timedelta, timezone

import boto3
import pytest
from fastapi.testclient import TestClient
from moto import mock_aws

import api.main as api_main
from api.main import app
from db.database import load_seed_data
from engine.collectors import flow_log_collector
from engine.collectors.flow_log_collector import FlowLogCollector
from engine.knock_check import Source, analyse_knocks, log_fields, parse_record
from engine.knock_runner import check_live_server
from engine.live_mode import LiveDataError
from engine.models import KnockStatus, Resource, ResourceType
from engine.quarantine_executor import QUARANTINE_SG_NAME, QuarantineError, QuarantineExecutor
from mcp_tools import tools

DEFAULT_FORMAT = (
    "${version} ${account-id} ${interface-id} ${srcaddr} ${dstaddr} ${srcport} ${dstport} ${protocol} "
    "${packets} ${bytes} ${start} ${end} ${action} ${log-status}"
)
SERVER = "10.0.1.5"
CLIENT = "10.0.2.9"
WEB_FROM_NETWORK = {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "10.0.0.0/16"}]}
ALL_FROM_ANYWHERE = {"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
ISOLATED = datetime(2026, 1, 1, tzinfo=timezone.utc)
WATCH_DAYS = 7


def _line(src="-", dst="-", sport="-", dport="-", action="-", status="OK", start=ISOLATED, proto=6, eni="eni-1"):
    begin = int(start.timestamp())
    proto = proto if status == "OK" else "-"
    return f"2 123456789012 {eni} {src} {dst} {sport} {dport} {proto} 1 40 {begin} {begin + 60} {action} {status}"


def _record(*args, hours=5.0, **kwargs):
    line = _line(*args, start=ISOLATED + timedelta(hours=hours), **kwargs)
    return parse_record(line, log_fields(DEFAULT_FORMAT))


def _heartbeat(hours=WATCH_DAYS * 24, status="NODATA"):
    return [_record(status=status, hours=h + 0.5) for h in range(hours)]


def _analyse(records, rules=(WEB_FROM_NETWORK,), now=None, sources=None, **kwargs):
    return analyse_knocks(
        "i-1", records, [SERVER], list(rules), ISOLATED, ISOLATED + timedelta(days=WATCH_DAYS),
        now=now or ISOLATED + timedelta(days=WATCH_DAYS), find_sources=lambda ips: sources or {}, **kwargs,
    )


# ── What counts as a knock ───────────────────────────────────────────────────

def test_blocked_visitor_that_the_old_rules_allowed_is_a_knock():
    report = _analyse(
        _heartbeat() + [_record(CLIENT, SERVER, 50000, 443, "REJECT"), _record(CLIENT, SERVER, 50001, 443, "REJECT", hours=9)],
        sources={CLIENT: Source(name="billing-app (i-9)")},
    )
    assert report.status == KnockStatus.KNOCKS_FOUND
    [visitor] = report.visitors
    assert (visitor.name, visitor.service, visitor.times_seen) == ("billing-app (i-9)", "HTTPS (port 443)", 2)
    assert visitor.first_seen < visitor.last_seen and not visitor.still_connected


@pytest.mark.parametrize("record", [
    _record("203.0.113.5", SERVER, 50000, 23, "REJECT"),      # Internet scan, never allowed
    _record(CLIENT, SERVER, 50000, 22, "REJECT"),             # Port was closed before as well
    _record(CLIENT, SERVER, 50000, 443, "REJECT", proto=17),  # UDP, the old rule was TCP
])
def test_attempts_the_old_rules_refused_are_only_counted(record):
    report = _analyse(_heartbeat() + [record])
    assert (report.status, report.visitors, report.ignored_attempts) == (KnockStatus.QUIET, [], 1)


def test_connection_open_since_before_the_cut_is_a_knock():
    report = _analyse(_heartbeat() + [_record(CLIENT, SERVER, 50000, 443, "ACCEPT"), _record(SERVER, CLIENT, 443, 50000, "ACCEPT")])
    assert report.status == KnockStatus.KNOCKS_FOUND
    assert report.visitors[0].still_connected
    assert report.calls_out == [], "the server's answers are not calls of its own"


@pytest.mark.parametrize("record", [
    _record(SERVER, "10.0.3.3", 45000, 5432, "REJECT"),   # Blocked call to a database
    _record("10.0.3.3", SERVER, 5432, 45000, "ACCEPT"),   # Answer on a database connection that is still open
])
def test_server_still_using_something_in_the_network_is_not_quiet(record):
    report = _analyse(_heartbeat() + [record])
    assert report.status == KnockStatus.KNOCKS_FOUND
    assert report.calls_out[0].service == "PostgreSQL (port 5432)"


def test_server_calling_the_internet_is_reported_as_a_note():
    report = _analyse(_heartbeat() + [_record(SERVER, "198.51.100.7", 45000, 443, "REJECT")])
    assert report.status == KnockStatus.QUIET
    assert "internet service" in report.notes[0]


def test_security_group_rules_use_the_groups_of_the_caller():
    rule = {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "UserIdGroupPairs": [{"GroupId": "sg-lb"}]}
    knock = [_record(CLIENT, SERVER, 50000, 443, "REJECT")]
    found = lambda records, sources: _analyse(_heartbeat() + records, [rule], sources=sources).status  # noqa: E731
    assert found(knock, {CLIENT: Source(name="lb", group_ids=["sg-lb"])}) == KnockStatus.KNOCKS_FOUND
    assert found(knock, {CLIENT: Source(name="other", group_ids=["sg-x"])}) == KnockStatus.QUIET
    assert found(knock, {}) == KnockStatus.KNOCKS_FOUND, "a caller nobody can identify must count"
    assert found([_record("2600:1f18::9", SERVER, 50000, 443, "REJECT")], {}) == KnockStatus.KNOCKS_FOUND


def test_other_rule_types():
    prefix_list = {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "PrefixListIds": [{"PrefixListId": "pl-1"}]}
    assert _analyse(_heartbeat() + [_record("203.0.113.5", SERVER, 50000, 443, "REJECT")], [prefix_list]).visitors
    ping = _analyse(_heartbeat() + [_record(CLIENT, SERVER, 0, 0, "REJECT", proto=1)], [ALL_FROM_ANYWHERE])
    assert ping.visitors[0].service == "Ping"
    internet = _analyse(_heartbeat() + [_record("203.0.113.5", SERVER, 50000, 80, "REJECT")], [ALL_FROM_ANYWHERE])
    assert internet.status == KnockStatus.KNOCKS_FOUND
    assert any("automatic scanner" in note for note in internet.notes)


def test_traffic_from_before_the_cut_is_ignored():
    assert _analyse(_heartbeat() + [_record(CLIENT, SERVER, 50000, 443, "ACCEPT", hours=-1)]).visitors == []


# ── "Quiet" needs proof ──────────────────────────────────────────────────────

def test_no_knocks_before_the_watch_period_ends_is_not_quiet():
    report = _analyse(_heartbeat(48), now=ISOLATED + timedelta(days=2))
    assert report.status == KnockStatus.WATCHING
    assert "day 3 of 7" in report.explanation


def test_first_minutes_are_watching():
    assert _analyse([], now=ISOLATED + timedelta(minutes=5)).status == KnockStatus.WATCHING


@pytest.mark.parametrize("records", [
    [],                              # No logs at all
    _heartbeat(100),                 # Logs end early
    _heartbeat(status="SKIPDATA"),   # AWS skipped the data
])
def test_missing_logs_are_never_quiet(records):
    assert _analyse(records).status == KnockStatus.UNKNOWN


def test_logs_that_were_not_read_to_the_end_are_never_quiet():
    assert _analyse(_heartbeat(), log_was_cut_short=True).status == KnockStatus.UNKNOWN


def test_unreadable_log_lines_are_skipped():
    fields = log_fields(DEFAULT_FORMAT)
    assert parse_record("too short", fields) is None
    assert parse_record(_line("a", "b", "x", "y", "REJECT"), fields) is None


# ── Reading AWS (against moto) ───────────────────────────────────────────────

@pytest.fixture
def aws(monkeypatch):
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    with mock_aws():
        yield boto3.client("ec2", region_name="us-east-1"), boto3.client("logs", region_name="us-east-1")


def _launch(ec2, name):
    ami = ec2.describe_images(Owners=["amazon"])["Images"][0]["ImageId"]
    vpc = ec2.describe_vpcs()["Vpcs"][0]["VpcId"]
    sg = ec2.create_security_group(GroupName=f"{name}-sg", Description=name, VpcId=vpc)["GroupId"]
    inst = ec2.run_instances(
        ImageId=ami, MinCount=1, MaxCount=1, SecurityGroupIds=[sg],
        TagSpecifications=[{"ResourceType": "instance", "Tags": [{"Key": "Name", "Value": name}]}],
    )["Instances"][0]
    return inst["InstanceId"], inst["PrivateIpAddress"], sg, vpc


class LiveServer:
    """An isolated server in moto whose network was cut eight days ago, with a seven-day watch period."""

    def __init__(self, ec2, logs, traffic_type="ALL"):
        self.ec2, self.logs = ec2, logs
        self.id, self.ip, self.old_sg, self.vpc = _launch(ec2, "server")
        self.client_id, self.client_ip, self.client_sg, _ = _launch(ec2, "billing-app")
        ec2.authorize_security_group_ingress(GroupId=self.old_sg, IpPermissions=[
            {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "UserIdGroupPairs": [{"GroupId": self.client_sg}]},
        ])
        if traffic_type:
            logs.create_log_group(logGroupName="flow")
            ec2.create_flow_logs(
                ResourceType="VPC", ResourceIds=[self.vpc], TrafficType=traffic_type, LogGroupName="flow",
                DeliverLogsPermissionArn="arn:aws:iam::123456789012:role/flow",
            )
        self.executor = QuarantineExecutor("us-east-1", ec2_client=ec2)
        resource = Resource(id=self.id, resource_type=ResourceType.EC2_INSTANCE, region="us-east-1")
        self.state = self.executor.quarantine(resource, "quar-test")
        self.cut = datetime.now(timezone.utc) - timedelta(days=8)
        self.state["network"]["isolated_at"] = self.cut.isoformat()

    def write_logs(self, *lines):
        eni = self.state["network"]["interface_id"]
        self.logs.create_log_stream(logGroupName="flow", logStreamName=f"{eni}-all")
        beats = [_line(status="NODATA", start=self.cut + timedelta(hours=h, minutes=30)) for h in range(8 * 24)]
        now = int(time.time() * 1000)
        events = [{"timestamp": now, "message": message} for message in beats + list(lines)]
        self.logs.put_log_events(logGroupName="flow", logStreamName=f"{eni}-all", logEvents=events)

    def check(self):
        return check_live_server(
            self.id, self.state, self.cut + timedelta(days=7), "us-east-1", executor=self.executor,
            collector=FlowLogCollector(ec2_client=self.ec2, logs_client=self.logs),
        )


def test_live_check_names_the_server_that_is_knocking(aws):
    server = LiveServer(*aws)
    server.write_logs(_line(server.client_ip, server.ip, 50000, 443, "REJECT", start=server.cut + timedelta(days=3)))
    report = server.check()
    assert report.status == KnockStatus.KNOCKS_FOUND
    assert report.visitors[0].name == f"billing-app ({server.client_id})"
    assert not report.simulated


def test_live_check_is_quiet_with_full_logs_and_no_knocks(aws):
    server = LiveServer(*aws)
    server.write_logs()
    assert server.check().status == KnockStatus.QUIET


@pytest.mark.parametrize("traffic_type, words", [(None, "not turned on"), ("ACCEPT", "needs ALL"), ("REJECT", "needs ALL")])
def test_live_check_without_usable_logs_is_unknown(aws, traffic_type, words):
    server = LiveServer(*aws, traffic_type=traffic_type)
    report = server.check()
    assert report.status == KnockStatus.UNKNOWN
    assert words in report.explanation
    ready, message = FlowLogCollector(ec2_client=server.ec2, logs_client=server.logs).check_ready(server.id)
    assert not ready and words in message


def test_live_check_is_unknown_when_the_isolation_was_undone(aws):
    server = LiveServer(*aws)
    server.write_logs()
    group = server.state["quarantine_sg_id"]
    rule = [{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]
    server.ec2.authorize_security_group_ingress(GroupId=group, IpPermissions=rule)
    assert "added rules" in server.check().explanation
    server.ec2.revoke_security_group_ingress(GroupId=group, IpPermissions=rule)
    server.executor.stop(server.id)
    assert "Only a running server" in server.check().explanation
    server.ec2.start_instances(InstanceIds=[server.id])
    server.ec2.modify_instance_attribute(InstanceId=server.id, Groups=[server.old_sg])
    report = server.check()
    assert report.status == KnockStatus.UNKNOWN and "no longer cut" in report.explanation


def test_long_logs_are_reported_as_cut_short(aws, monkeypatch):
    server = LiveServer(*aws)
    server.write_logs()
    monkeypatch.setattr(flow_log_collector, "MAX_LOG_PAGES", 0)
    assert server.check().status == KnockStatus.UNKNOWN


def test_unreadable_logs_raise_instead_of_looking_quiet(aws):
    server = LiveServer(*aws)
    server.logs.delete_log_group(logGroupName="flow")
    with pytest.raises(LiveDataError):
        server.check()


def test_quarantines_from_before_this_check_are_unknown():
    old_state = {"previous": {"instance_state": "running"}}
    report = check_live_server("i-1", old_state, datetime.now(timezone.utc), "us-east-1")
    assert report.status == KnockStatus.UNKNOWN


def test_quarantine_group_with_added_rules_is_refused(aws):
    ec2, _ = aws
    inst, _, sg, vpc = _launch(ec2, "server")
    ec2.create_security_group(GroupName=QUARANTINE_SG_NAME, Description="x", VpcId=vpc)  # Still allows all outbound
    with pytest.raises(QuarantineError, match="should block everything"):
        QuarantineExecutor("us-east-1", ec2_client=ec2).quarantine(
            Resource(id=inst, resource_type=ResourceType.EC2_INSTANCE), "quar-test")
    desc = ec2.describe_instances(InstanceIds=[inst])["Reservations"][0]["Instances"][0]
    assert [g["GroupId"] for g in desc["SecurityGroups"]] == [sg]


def test_ipv6_outbound_rule_is_removed_too(aws):
    ec2, _ = aws
    vpc = ec2.create_vpc(CidrBlock="10.9.0.0/16", AmazonProvidedIpv6CidrBlock=True)["Vpc"]["VpcId"]
    executor = QuarantineExecutor("us-east-1", ec2_client=ec2)
    ordinary = ec2.create_security_group(GroupName="ordinary", Description="x", VpcId=vpc)["GroupId"]
    assert any(rule["Ipv6Ranges"] for rule in executor._outbound_rules(ordinary)), "AWS adds this rule by itself"
    assert executor._outbound_rules(executor._get_or_create_quarantine_sg(vpc)) == []


def test_group_that_still_allows_traffic_is_never_used(aws, monkeypatch):
    ec2, _ = aws
    monkeypatch.setattr(ec2, "revoke_security_group_egress", lambda **kwargs: None)
    with pytest.raises(QuarantineError, match="still allows outbound"):
        QuarantineExecutor("us-east-1", ec2_client=ec2)._get_or_create_quarantine_sg(
            ec2.describe_vpcs()["Vpcs"][0]["VpcId"])


# ── The whole flow through the API ───────────────────────────────────────────

BUSY, UNUSED, STOPPED, VOLUME = "i-0b2c3d4e5f6a7b8c9", "i-0d4e5f6a7b8c9d0e1", "i-0c3d4e5f6a7b8c9d0", "vol-04d5e6f7a8b9c0d1e"


@pytest.fixture
def client():
    load_seed_data(force_reload=True)
    yield TestClient(app)
    load_seed_data(force_reload=True)


def _post(client, resource_id, action, **body):
    return client.post(f"/resources/{resource_id}/{action}", json=body)


def test_quiet_server_can_be_stopped_and_rolled_back(client):
    assert _post(client, UNUSED, "quarantine", approved_by="ankit").json()["status"] == "watching"
    report = _post(client, UNUSED, "knock-check").json()
    assert (report["status"], report["simulated"]) == ("quiet", True)
    assert report["watched_from"] < report["checked_at"], "sample dates must not be in the future"
    stopped = _post(client, UNUSED, "stop", approved_by="ankit").json()
    assert (stopped["status"], stopped["mode"]) == ("quarantined", "simulation")
    assert _post(client, UNUSED, "stop", approved_by="ankit").status_code == 400
    assert _post(client, UNUSED, "knock-check").status_code == 400
    assert _post(client, UNUSED, "rollback", reason="test").json()["status"] == "rolled_back"


def test_busy_server_is_not_stopped_without_acknowledgement(client):
    _post(client, BUSY, "quarantine", approved_by="ankit")
    refused = _post(client, BUSY, "stop", approved_by="ankit")
    assert refused.status_code == 409 and "still tried to use" in refused.json()["detail"]
    audit = client.get(f"/resources/{BUSY}/audit").json()["quarantine_workflows"][0]
    assert audit["status"] == "watching" and audit["problem_detected"]
    assert audit["knock_checks"][0]["visitors"][0]["name"].startswith("nightly-report-runner")
    assert _post(client, BUSY, "stop", approved_by="ankit", acknowledge_knocks=True).status_code == 200
    logs = client.get(f"/resources/{BUSY}/audit").json()["quarantine_workflows"][0]["logs"]
    assert any("although the knocking check says 'knocks_found'" in line for line in logs)


def test_requests_that_make_no_sense_are_refused(client):
    assert _post(client, "i-nope", "knock-check").status_code == 404
    assert _post(client, UNUSED, "knock-check").status_code == 400, "not in quarantine"
    assert _post(client, UNUSED, "stop", approved_by="").status_code == 422
    _post(client, VOLUME, "quarantine", approved_by="ankit")
    assert _post(client, VOLUME, "knock-check").status_code == 400
    _post(client, STOPPED, "quarantine", approved_by="ankit", acknowledge_high_risk=True)
    if client.get(f"/resources/{STOPPED}/audit").json()["quarantine_workflows"]:
        assert _post(client, STOPPED, "knock-check").json()["status"] == "unknown"
        assert _post(client, STOPPED, "stop", approved_by="ankit").status_code == 400


def test_agent_tool_reports_knocks(client):
    _post(client, BUSY, "quarantine", approved_by="ankit")
    assert tools.check_who_is_knocking(BUSY)["status"] == "knocks_found"


def test_failed_live_stop_keeps_the_server_in_the_watching_step(client, monkeypatch):
    class Executor:
        def __init__(self, region_name):
            pass

        def quarantine(self, resource, quarantine_id):
            return {"snapshot_ids": ["snap-1"], "actions": [], "resource_type": "ec2_instance", "network": {"x": 1},
                    "previous": {"instance_state": "running"}}

        def stop(self, instance_id):
            raise QuarantineError("stop denied")

    unknown = lambda *a: api_main.KnockReport(resource_id=UNUSED, status="unknown", explanation="no logs")  # noqa: E731
    monkeypatch.setattr(api_main, "_is_live_mode", lambda: True)
    monkeypatch.setattr(api_main, "QuarantineExecutor", Executor)
    monkeypatch.setattr(api_main, "check_live_server", unknown)
    assert "still running and still billed" in _post(client, UNUSED, "quarantine", approved_by="ankit").json()["message"]
    assert _post(client, UNUSED, "stop", approved_by="ankit").status_code == 409, "unknown is not quiet"
    assert _post(client, UNUSED, "stop", approved_by="ankit", acknowledge_knocks=True).status_code == 502
    workflow = client.get(f"/resources/{UNUSED}/audit").json()["quarantine_workflows"][0]
    assert workflow["status"] == "watching" and "STOP FAILED" in workflow["logs"][-1]
