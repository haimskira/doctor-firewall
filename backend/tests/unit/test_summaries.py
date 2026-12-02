"""Address objects summarised into one network: exact (``compact_rule_field``) and wider
(``summarize_network``: at least 1/8 filled, never across another system or tier)."""

from __future__ import annotations

import ipaddress
from collections import Counter, defaultdict
from types import SimpleNamespace
from typing import Any, cast

import pytest

from app.analysis import summarize
from app.analysis.expand import Resolver
from app.analysis.recommend import Estate, Obj, Ref, RuleInfo
from app.analysis.score import AssetIndex
from app.analysis.summarize import Span, find_summaries
from app.models.inventory import Policy


def _net(text: str) -> Span:
    net = ipaddress.ip_network(text)
    return (net.version, int(net.network_address), int(net.broadcast_address))


def _hosts(prefix: str, step: int, count: int) -> list[Span]:
    base = int(ipaddress.ip_network(prefix).network_address)
    return [(4, base + i * step, base + i * step) for i in range(count)]


def _values(spans: list[Span | None], **kw: Any) -> list[tuple[str, int]]:
    return [(s.value, s.added) for s in find_summaries(spans, **kw)]


# ------------------------------------------------------------------ the arithmetic


def test_forty_hosts_of_a_segment_become_its_network() -> None:
    hosts: list[Span | None] = list(_hosts("10.1.1.0/24", 6, 40))  # .0 ... .234
    assert _values(hosts) == [("10.1.1.0/24", 216)]


def test_three_slash_24s_become_a_slash_22_never_wider() -> None:
    nets: list[Span | None] = [_net("10.1.0.0/24"), _net("10.1.1.0/24"), _net("10.1.2.0/24")]
    # A /21 or /20 would still be 1/8 filled, but adds more than one /24 at under half filled.
    assert _values(nets) == [("10.1.0.0/22", 256)]


def test_networks_filled_exactly_and_the_exact_only_mode() -> None:
    four: list[Span | None] = [_net(f"10.1.{i}.0/24") for i in range(4)]
    assert _values(four) == [("10.1.0.0/22", 0)]
    assert _values(four, widen=False) == [("10.1.0.0/22", 0)]
    hosts: list[Span | None] = list(_hosts("10.1.1.0/24", 6, 40))
    assert _values(hosts, widen=False) == []  # nothing exact: the /24 adds addresses


def test_too_few_objects_or_too_sparse_or_too_wide_stay() -> None:
    two: list[Span | None] = [_net("10.1.0.0/24"), _net("10.1.2.0/24")]
    assert _values(two) == []  # half the /22, but only two objects
    sparse: list[Span | None] = list(_hosts("10.1.1.0/24", 11, 24))  # under 1/8 at every size
    assert _values(sparse) == []
    huge: list[Span | None] = [_net("10.0.0.0/16"), _net("10.1.0.0/16"), _net("10.2.0.0/16")]
    assert _values(huge) == []  # a /14 is wider than /16
    big: list[Span | None] = [_net(f"10.0.{i}.0/18") for i in (0, 64, 128)]
    assert _values(big) == [("10.0.0.0/16", 16384)]  # three quarters filled: a /16 is fine


def test_the_smallest_network_holding_the_objects_wins() -> None:
    three: list[Span | None] = [(4, x, x) for x in (167837953, 167837954, 167837955)]
    assert _values(three) == [("10.1.1.0/30", 1)]  # .1-.3: a /28 holds the same objects


def test_another_system_in_the_added_addresses_vetoes_the_network() -> None:
    hosts: list[Span | None] = list(_hosts("10.1.1.0/24", 6, 40))
    assert _values(hosts, foreign=lambda _p, _inside: True) == []


def test_objects_that_never_move_are_left_alone() -> None:
    spans: list[Span | None] = [*_hosts("10.1.1.0/24", 6, 40), None, None]
    (s,) = find_summaries(spans)
    assert s.members == tuple(range(40))


# ------------------------------------------------------------------ the recommenders


class _Estate:
    """What the summary recommenders read."""

    def __init__(
        self,
        objects: list[Obj],
        members: dict[str, list[Ref]] | None = None,
        rule_users: dict[str, set[int]] | None = None,
        routes: dict[str, int] | None = None,
        assets: list[tuple[str, str, str, str | None]] | None = None,
    ) -> None:
        self.objects = {o.fmc_id: o for o in objects}
        self.members = members or {}
        self.parents: dict[str, set[str]] = defaultdict(set)
        for gid, refs in self.members.items():
            for m in refs:
                if m.object_id is not None:
                    self.parents[m.object_id].add(gid)
        self.rule_users = rule_users or {}
        self.route_users: Counter[str] = Counter(routes or {})
        self.assets = AssetIndex(assets or [])
        self.resolver = Resolver(
            {o.fmc_id: (o.kind, o.value) for o in objects},
            {
                g: [(m.object_id, m.literal, m.literal_kind) for m in refs]
                for g, refs in self.members.items()
            },
        )
        self.types: dict[str, str] = {}

    def existing_object(self, kind: str, value: str) -> Obj | None:
        return next((o for o in self.objects.values() if (o.kind, o.value) == (kind, value)), None)

    def cyclic_groups(self) -> frozenset[str]:
        return frozenset()

    def ref_json(self, ref: Ref) -> dict[str, Any]:
        return Estate.ref_json(cast(Estate, self), ref)

    def refs_json(self, refs: list[Ref]) -> list[dict[str, Any]]:
        return [self.ref_json(r) for r in refs]

    def obj_json(self, o: Obj) -> dict[str, Any]:
        return {"id": o.fmc_id, "type": "", "name": o.name}

    def rule_sample(self, ids: Any) -> list[dict[str, Any]]:
        return [{"id": str(i)} for i in sorted(ids)]

    def access_policies(self, ids: Any) -> list[str]:
        return ["P1"]


class _Evaluator:
    def __init__(self, estate: Any) -> None:
        pass

    def evaluate(self, info: RuleInfo, refs: dict[str, list[Ref]]) -> tuple[int, None]:
        return sum(len(v) for v in refs.values()), None


@pytest.fixture(autouse=True)
def _plain(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(summarize, "Evaluator", _Evaluator)
    monkeypatch.setattr(
        summarize, "proposed_object_name", lambda _e, kind, value: f"N_{value.replace('/', '-')}"
    )


POLICY = cast(Policy, SimpleNamespace(fmc_id="P1", name="ACP", kind="access"))
HOSTS = [f"10.1.1.{i * 6}/32" for i in range(40)]
HOST_OBJECTS = [Obj(f"h{i}", f"H{i}", "host", v, False) for i, v in enumerate(HOSTS)]


def _rule(rid: int, refs: dict[str, list[Ref]]) -> RuleInfo:
    rule = SimpleNamespace(
        id=rid,
        fmc_id=f"R{rid}",
        rule_index=rid,
        name=f"RULE-{rid}",
        action="ALLOW",
        enabled=True,
        section="mandatory",
        category=None,
        policy_fmc_id="P1",
        policy_kind="access",
        attrs={},
        hit_count=1,
    )
    return RuleInfo(cast(Any, rule), refs, {}, sum(len(v) for v in refs.values()), None)


def _run(estate: _Estate, rules: list[RuleInfo]) -> dict[str, Any]:
    drafts = summarize.recommend_rule_summaries(cast(Estate, estate), POLICY, rules)
    return {d.kind: d for d in drafts}


def test_hosts_in_a_rule_field_are_summarised_into_their_network() -> None:
    estate = _Estate(HOST_OBJECTS)
    refs = [Ref(o.fmc_id, o.name) for o in HOST_OBJECTS]
    drafts = _run(estate, [_rule(1, {"dst_net": refs, "src_net": [Ref("x", "X")]})])
    assert set(drafts) == {"summarize_network"}  # the hosts are not consecutive: nothing exact
    draft = drafts["summarize_network"]
    assert draft.warnings == ["summary_widens", "summary_unclassified"]
    assert draft.preview["after"][0]["fields"]["dst_net"] == ["N_10.1.1.0-24"]
    (row,) = draft.preview["summary"]["rows"]
    assert (row["value"], row["count"], row["added"], row["status"]) == (
        "10.1.1.0/24",
        40,
        216,
        "new",
    )
    assert draft.plan["executable"] is True
    create, update = draft.plan["ops"]
    assert (create["op"], create["kind"], create["value"]) == (
        "create_object",
        "network",
        "10.1.1.0/24",
    )
    assert update["op"] == "update_rule"
    assert update["set"] == {
        "dst_net": [{"temp": "new:1", "type": "Network", "name": "N_10.1.1.0-24"}]
    }


def test_an_existing_object_with_the_value_is_reused() -> None:
    segment = Obj("seg", "SRV-SEGMENT", "network", "10.1.1.0/24", False)
    estate = _Estate([*HOST_OBJECTS, segment])
    refs = [Ref(o.fmc_id, o.name) for o in HOST_OBJECTS]
    draft = _run(estate, [_rule(1, {"dst_net": refs})])["summarize_network"]
    (update,) = draft.plan["ops"]
    assert update["set"] == {"dst_net": [{"id": "seg", "type": "", "name": "SRV-SEGMENT"}]}


def test_an_asset_of_another_system_among_the_added_addresses_blocks_it() -> None:
    assets: list[tuple[str, str, str, str | None]] = [
        ("10.1.1.0/25", "PAY", "GOLD", None),
        ("10.1.1.250/32", "HR", "SILVER", None),  # inside the /24, outside the hosts
    ]
    refs = [Ref(o.fmc_id, o.name) for o in HOST_OBJECTS]
    around = _run(_Estate(HOST_OBJECTS, assets=assets), [_rule(1, {"dst_net": refs})])
    rows = around["summarize_network"].preview["summary"]["rows"]
    # Never the /24 (nor a /25 or /26 holding .250): smaller networks around the HR address.
    assert [r["value"] for r in rows] == ["10.1.1.0/25", "10.1.1.128/26", "10.1.1.192/27"]
    assert "H38" in around["summarize_network"].preview["after"][0]["fields"]["dst_net"]
    same: list[tuple[str, str, str, str | None]] = [("10.1.1.0/24", "PAY", "GOLD", None)]
    allowed = _run(_Estate(HOST_OBJECTS, assets=same), [_rule(1, {"dst_net": refs})])
    assert allowed["summarize_network"].warnings == ["summary_widens"]  # all of it is known


def test_consecutive_objects_in_a_rule_field_merge_exactly() -> None:
    quarters = [Obj(f"q{i}", f"Q{i}", "network", f"10.2.{i}.0/24", False) for i in range(4)]
    stray = Obj("in", "INSIDE", "host", "10.2.1.7/32", False)  # covered by Q1
    estate = _Estate([*quarters, stray])
    refs = [Ref(o.fmc_id, o.name) for o in [*quarters, stray]]
    drafts = _run(estate, [_rule(1, {"src_net": refs})])
    assert set(drafts) == {"compact_rule_field"}
    draft = drafts["compact_rule_field"]
    assert draft.warnings == []
    assert draft.preview["after"][0]["fields"]["src_net"] == ["N_10.2.0.0-22"]
    assert draft.preview["summary"]["covered"] == [{"field": "src_net", "label": "INSIDE"}]


def test_groups_are_widened_only_under_access_rules() -> None:
    group = Obj("G", "SERVERS", "network_group", None, False)
    members = {"G": [Ref(o.fmc_id, o.name) for o in HOST_OBJECTS]}
    infos = {1: _rule(1, {"dst_net": [Ref("G", "SERVERS")]})}
    estate = _Estate([*HOST_OBJECTS, group], members, rule_users={"G": {1}})
    (draft,) = summarize.recommend_group_summaries(cast(Estate, estate), infos, set())
    assert draft.kind == "summarize_network"
    assert draft.preview["objects"]["after"][0]["members"] == ["N_10.1.1.0-24"]
    assert draft.preview["policies"] == ["P1"]
    assert draft.plan["ops"][-1]["op"] == "update_group"
    # Also used by a NAT rule (not an access / prefilter rule): never widened.
    nat = _Estate([*HOST_OBJECTS, group], members, rule_users={"G": {1, 99}})
    assert summarize.recommend_group_summaries(cast(Estate, nat), infos, set()) == []
    routed = _Estate([*HOST_OBJECTS, group], members, rule_users={"G": {1}}, routes={"G": 1})
    assert summarize.recommend_group_summaries(cast(Estate, routed), infos, set()) == []
