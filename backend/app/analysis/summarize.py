"""Address objects summarised into one network: ``compact_rule_field`` and ``summarize_network``.

A rule field (or a group) listing many hosts / networks of one segment costs one ACE per object
and hides what the rule is for. Two recommendations:

* ``compact_rule_field`` — exact, ``compact_group``'s rewrite applied to the address objects
  listed directly in a rule's source / destination: an object another one covers goes, objects
  that touch or overlap merge into one host / network / range. Same traffic, fewer ACEs.
* ``summarize_network`` — wider: address objects (listed directly in a rule's source /
  destination, or direct members of a network group) are replaced by the network that holds
  them, also when they do not fill it. The rule then matches that network's other addresses
  too, so it changes behaviour and is proposed only when every condition holds:

  - at least :data:`MIN_MEMBERS` objects lie inside the network and fill at least
    1 / :data:`FILL_DIVISOR` of it — 32 hosts of a /24, three of the four /24s of a /22;
  - it adds at most :data:`SLACK` addresses (about one /24) unless the objects fill at least
    half of it — three /24s become a /22, never a /20;
  - it is the smallest network holding those objects, and not wider than /16 (IPv6: /48);
  - no confirmed asset of another system or tier lies among the added addresses (the asset
    table); added addresses the table does not know are flagged (``summary_unclassified``);
  - a group is widened only when every rule using it, directly or through a parent group, is an
    access / prefilter rule — never under NAT, decryption or a static route.

  The widest such network wins; networks the objects fill exactly are taken along. An object
  another one already covers does not count towards a network (a /24 with forty of its own
  hosts beside it is one object, not forty-one).

Objects whose value may differ per device (overridable), groups, FQDNs and anything that is not
one address block never move. An existing object with the summary's value is reused, otherwise
one is created under the naming convention.
"""

from __future__ import annotations

import ipaddress
from bisect import bisect_left, bisect_right
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from typing import Any

from app.analysis.compact import (
    MAX_MEMBERS,
    NETWORK,
    _ace_delta,
    _ancestors,
    _drop_covered,
    _Member,
    _member,
    _merge_blocks,
)
from app.analysis.expand import literal_leaves, rule_conditions
from app.analysis.naming import MAX_NAME, disambiguate
from app.analysis.recommend import (
    Draft,
    Estate,
    Evaluator,
    Obj,
    Ref,
    RuleInfo,
    _object_target,
    _old_score,
    _plan,
    _policy_ref,
    _rule_dict,
    _rule_target,
    proposed_object_name,
    rule_view,
    shadowed,
    with_status,
)
from app.analysis.space import AddressSet
from app.models.inventory import Policy

MIN_MEMBERS = 3  # objects inside a network before it may be wider than they are
FILL_DIVISOR = 8  # they fill at least 1/8 of it
SLACK = 256  # addresses a sparsely filled network may add (about one /24)
BITS = {4: 32, 6: 128}
WIDEST = {4: 16, 6: 48}  # never summarise into a wider network
FIELDS = ("src_net", "dst_net")
SAMPLE = 50  # member names listed per summary

Span = tuple[int, int, int]  # (IP version, first, last)


@dataclass(frozen=True)
class Summary:
    """One network replacing the objects at ``members`` (positions in the list)."""

    version: int
    lo: int
    hi: int
    members: tuple[int, ...]
    covered: int  # addresses the members hold inside it

    @property
    def size(self) -> int:
        return self.hi - self.lo + 1

    @property
    def added(self) -> int:
        return self.size - self.covered

    @property
    def exact(self) -> bool:
        return self.added == 0

    @property
    def prefix(self) -> int:
        return BITS[self.version] - (self.size.bit_length() - 1)

    @property
    def value(self) -> str:
        ip = ipaddress.IPv4Address(self.lo) if self.version == 4 else ipaddress.IPv6Address(self.lo)
        return f"{ip}/{self.prefix}"


def _union(spans: Iterable[tuple[int, int]]) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    for lo, hi in sorted(spans):
        if out and lo <= out[-1][1] + 1:
            out[-1] = (out[-1][0], max(out[-1][1], hi))
        else:
            out.append((lo, hi))
    return out


def _aset(spans: Iterable[Span]) -> AddressSet:
    listed = list(spans)
    return AddressSet(
        v4=tuple(_union((lo, hi) for v, lo, hi in listed if v == 4)),
        v6=tuple(_union((lo, hi) for v, lo, hi in listed if v == 6)),
    )


def _gaps(prefix: Span, inside: Sequence[Span]) -> list[Span]:
    """The addresses of ``prefix`` that none of ``inside`` holds."""
    version, lo, hi = prefix
    out: list[Span] = []
    cursor = lo
    for a, b in _union((x, y) for _, x, y in inside):
        if a > cursor:
            out.append((version, cursor, a - 1))
        cursor = max(cursor, b + 1)
    if cursor <= hi:
        out.append((version, cursor, hi))
    return out


def find_summaries(
    spans: Sequence[Span | None],
    foreign: Callable[[Span, list[Span]], bool] | None = None,
    *,
    widen: bool = True,
) -> list[Summary]:
    """The networks a list's address objects summarise into. ``spans[i]`` is object ``i``'s
    address block, None for what never moves; ``foreign(network, inside)`` vetoes a network that
    would add another system's addresses. Only exactly filled networks when ``widen`` is off."""
    rows: dict[int, list[tuple[int, int, int]]] = {4: [], 6: []}
    for i, span in enumerate(spans):
        if span is not None:
            rows[span[0]].append((span[1], span[2], i))
    if sum(len(r) for r in rows.values()) < 2:
        return []
    for r in rows.values():
        r.sort()
    starts = {v: [lo for lo, _, _ in r] for v, r in rows.items()}
    candidates: set[Span] = set()
    for version, items in rows.items():
        bits = BITS[version]
        for lo, hi, _ in items:
            for plen in range(bits - (lo ^ hi).bit_length(), WIDEST[version] - 1, -1):
                host = bits - plen
                plo = (lo >> host) << host
                phi = plo + (1 << host) - 1
                if (plo, phi) != (lo, hi):  # the object itself is no summary
                    candidates.add((version, plo, phi))
    found: list[Summary] = []
    for version, plo, phi in candidates:
        items = rows[version]
        inside = [
            (lo, hi, i)
            for lo, hi, i in items[
                bisect_left(starts[version], plo) : bisect_right(starts[version], phi)
            ]
            if hi <= phi
        ]
        if len(inside) < 2:
            continue
        first = min(lo for lo, _, _ in inside)
        last = max(hi for _, hi, _ in inside)
        if BITS[version] - (first ^ last).bit_length() != BITS[version] - (
            (phi - plo + 1).bit_length() - 1
        ):
            continue  # a smaller network holds the same objects: that one is the candidate
        covered = sum(b - a + 1 for a, b in _union((lo, hi) for lo, hi, _ in inside))
        size = phi - plo + 1
        if covered < size:
            if not widen or len(inside) < MIN_MEMBERS or covered * FILL_DIVISOR < size:
                continue
            if size - covered > SLACK and covered * 2 < size:
                continue
            if foreign is not None and foreign(
                (version, plo, phi), [(version, lo, hi) for lo, hi, _ in inside]
            ):
                continue
        found.append(Summary(version, plo, phi, tuple(sorted(i for *_, i in inside)), covered))
    # Widest first; networks are nested or disjoint, so one inside a chosen one is skipped.
    found.sort(key=lambda s: (-s.size, s.version, s.lo))
    chosen: dict[Span, Summary] = {}
    for s in found:
        bits = BITS[s.version]
        nested = False
        for plen in range(s.prefix - 1, WIDEST[s.version] - 1, -1):
            host = bits - plen
            plo = (s.lo >> host) << host
            if (s.version, plo, plo + (1 << host) - 1) in chosen:
                nested = True
                break
        if not nested:
            chosen[(s.version, s.lo, s.hi)] = s
    return sorted(chosen.values(), key=lambda s: (s.version, s.lo))


def _foreign(estate: Estate) -> Callable[[Span, list[Span]], bool]:
    """A network adding addresses of a confirmed asset whose system / tier none of the
    summarised objects has (unclassified objects: any asset in the added space)."""
    assets = estate.assets

    def check(prefix: Span, inside: list[Span]) -> bool:
        if not len(assets):
            return False
        own = {(e.system, e.tier) for e in assets.touching(_aset(inside))}
        return any((e.system, e.tier) not in own for e in assets.touching(_aset([prefix])))

    return check


def _unclassified(estate: Estate, summaries: list[Summary], spans: Sequence[Span | None]) -> bool:
    """Some added address of a widening summary is in no confirmed asset."""
    gaps: list[Span] = []
    for s in summaries:
        if not s.exact:
            inside = [sp for i in s.members if (sp := spans[i]) is not None]
            gaps += _gaps((s.version, s.lo, s.hi), inside)
    if not gaps:
        return False
    return not len(estate.assets) or estate.assets.unclassified(_aset(gaps))


def _span(m: _Member) -> Span | None:
    if not m.candidate or len(m.intervals) != 1:
        return None
    version, lo, hi = m.intervals[0]
    return (int(version), lo, hi)


@dataclass
class _Rewrite:
    """One list (rule field or group members) after the rewrite."""

    refs: list[Ref]
    creates: dict[str, tuple[Obj | None, str, str]]  # name -> (reused object, kind, value)
    rows: list[dict[str, Any]] = field(default_factory=list)
    covered: list[str] = field(default_factory=list)
    unclassified: bool = False

    @property
    def added(self) -> int:
        return sum(int(r["added"]) for r in self.rows)

    @property
    def widens(self) -> bool:
        return any(not r["exact"] for r in self.rows)

    def valued(self) -> list[Ref]:
        """The list with each object to create standing as its value (an inline literal)."""
        out: list[Ref] = []
        for r in self.refs:
            if r.object_id is None and r.literal is None:
                value = self.creates[r.name][2]
                out.append(Ref(None, r.name, value, "range" if "-" in value else "address"))
            else:
                out.append(r)
        return out


def _rewrite(
    estate: Estate,
    refs: list[Ref],
    blocks: list[tuple[str, str, list[int], int]],
    covered: Iterable[int],
    taken: set[str],
) -> _Rewrite | None:
    """Replace each block's objects (``(kind, value, positions, added)``) by one object holding
    its value (an existing one, else a new one) and drop the ``covered`` positions."""
    replacement: dict[int, Ref | None] = {}
    creates: dict[str, tuple[Obj | None, str, str]] = {}
    rows: list[dict[str, Any]] = []
    local = set(taken)
    for kind, value, positions, added in blocks:
        existing = estate.existing_object(kind, value)
        if existing is not None:
            name = existing.name
        else:
            proposed = proposed_object_name(estate, kind, value)
            if proposed is None:
                continue
            name = disambiguate(proposed[:MAX_NAME], local)
            local.add(name)
        creates[name] = (existing, kind, value)
        first, *rest = sorted(positions)
        replacement[first] = Ref(existing.fmc_id if existing else None, name)
        for p in rest:
            replacement[p] = None
        rows.append(
            {
                "value": value,
                "name": name,
                "status": "kept" if existing else "new",
                "members": [refs[p].label for p in sorted(positions)][:SAMPLE],
                "count": len(positions),
                "added": added,
                "exact": added == 0,
            }
        )
    gone = [p for p in covered if p not in replacement]
    for p in gone:
        replacement[p] = None
    if not replacement:
        return None
    taken |= {n for n, (existing, _, _) in creates.items() if existing is None}
    out: list[Ref] = []
    seen: set[str] = set()
    for p, ref in enumerate(refs):
        new = replacement.get(p, ref)
        if new is None:
            continue
        key = new.identity if new.object_id is not None or new.literal is not None else new.name
        if key not in seen:
            seen.add(key)
            out.append(new)
    return _Rewrite(out, creates, rows, [refs[p].label for p in gone])


def _exact(estate: Estate, refs: list[Ref], taken: set[str]) -> _Rewrite | None:
    """``compact_group``'s rewrite on one rule field."""
    members = [_member(estate, r, NETWORK) for r in refs]
    covered = _drop_covered(members)
    gone = {id(m) for m in covered}
    remaining = [m for m in members if m.candidate and id(m) not in gone]
    position = {id(m): p for p, m in enumerate(members)}
    blocks = [
        (kind, value, [position[id(m)] for m in ms], 0)
        for (kind, value), ms in _merge_blocks(remaining, NETWORK)
        if len(ms) > 1
    ]
    return _rewrite(estate, refs, blocks, (position[id(m)] for m in covered), taken)


def _wide(estate: Estate, refs: list[Ref], taken: set[str]) -> _Rewrite | None:
    """Summaries of one list with at least one widening network (None: nothing to widen)."""
    members = [_member(estate, r, NETWORK) for r in refs]
    covered = {id(m) for m in _drop_covered(members)}
    spans = [None if id(m) in covered else _span(m) for m in members]
    summaries = find_summaries(spans, _foreign(estate))
    if not any(not s.exact for s in summaries):
        return None
    # An object another one covers goes too when it lies inside a summary.
    inside_covered: list[int] = []
    for p, m in enumerate(members):
        sp = _span(m) if id(m) in covered else None
        if sp is not None and any(
            s.version == sp[0] and s.lo <= sp[1] and sp[2] <= s.hi for s in summaries
        ):
            inside_covered.append(p)
    blocks = [("network", s.value, list(s.members), s.added) for s in summaries]
    result = _rewrite(estate, refs, blocks, inside_covered, taken)
    if result is None or not result.widens:
        return None
    result.unclassified = _unclassified(estate, summaries, spans)
    return result


def _plan_refs(
    estate: Estate, refs: list[Ref], made: dict[str, dict[str, Any]]
) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for r in refs:
        if r.object_id is None and r.literal is None:
            out.append(made[r.name])
        else:
            out.append(estate.ref_json(r))
    return out


def _make(
    estate: Estate, pb: Any, creates: dict[str, tuple[Obj | None, str, str]]
) -> dict[str, dict[str, Any]]:
    made: dict[str, dict[str, Any]] = {}
    for name, (existing, kind, value) in creates.items():
        if existing is None:
            made[name] = pb.create_object(kind, name, value=value)
    return made


def _summary_preview(
    rewrites: dict[str | None, _Rewrite], before: int, after: int
) -> dict[str, Any]:
    return {
        "rows": [{**row, "field": fld} for fld, rw in rewrites.items() for row in rw.rows],
        "covered": [{"field": fld, "label": c} for fld, rw in rewrites.items() for c in rw.covered],
        "added_total": sum(rw.added for rw in rewrites.values()),
        "unclassified": any(rw.unclassified for rw in rewrites.values()),
        "objects_before": before,
        "objects_after": after,
    }


def taken_names(estate: Estate) -> set[str]:
    """Object names in use; the recommenders add the names they propose, so two proposals of
    one analysis never create two objects with the same name."""
    return {o.name for o in estate.objects.values()}


def recommend_rule_summaries(
    estate: Estate, policy: Policy, rules: list[RuleInfo], taken: set[str] | None = None
) -> list[Draft]:
    """``compact_rule_field`` and ``summarize_network`` for the rules of one access / prefilter
    policy (both may come for one rule: they rewrite the same field, staging holds the second)."""
    evaluator = Evaluator(estate)
    taken = taken_names(estate) if taken is None else taken
    drafts: list[Draft] = []
    for info in rules:
        r = info.rule
        if not r.enabled or shadowed(info) or info.unmodelled:
            continue
        held = set(rule_conditions(r.attrs))
        exact: dict[str | None, _Rewrite] = {}
        wide: dict[str | None, _Rewrite] = {}
        for fld in FIELDS:
            refs = info.refs.get(fld, [])
            if fld in held or not 2 <= len(refs) <= MAX_MEMBERS:
                continue
            if (rw := _exact(estate, refs, taken)) is not None:
                exact[fld] = rw
            if (rw := _wide(estate, refs, taken)) is not None:
                wide[fld] = rw
        for kind, rewrites in (("compact_rule_field", exact), ("summarize_network", wide)):
            if rewrites:
                drafts.append(_rule_draft(estate, evaluator, policy, info, kind, rewrites))
    return drafts


def _rule_draft(
    estate: Estate,
    evaluator: Evaluator,
    policy: Policy,
    info: RuleInfo,
    kind: str,
    rewrites: dict[str | None, _Rewrite],
) -> Draft:
    r = info.rule
    refs = {**info.refs, **{str(f): rw.refs for f, rw in rewrites.items()}}
    # New objects do not exist yet: the evaluator reads them as their value.
    ace, score = evaluator.evaluate(
        info, {**info.refs, **{str(f): rw.valued() for f, rw in rewrites.items()}}
    )
    old_score = _old_score(info)
    before = rule_view(info)
    count_before = sum(len(info.refs.get(str(f), [])) for f in rewrites)
    count_after = sum(len(rw.refs) for rw in rewrites.values())
    creates = {n: c for rw in rewrites.values() for n, c in rw.creates.items()}
    changed = sorted(str(f) for f in rewrites)

    def build(pb: Any) -> None:
        made = _make(estate, pb, creates)
        pb.update_rule(
            _rule_dict(info),
            {f: estate.refs_json(info.refs.get(f, [])) for f in changed},
            {f: _plan_refs(estate, rewrites[f].refs, made) for f in changed},
        )

    summary = _summary_preview(rewrites, count_before, count_after)
    preview: dict[str, Any] = {
        "policy": _policy_ref(policy),
        "before": [before],
        "after": [with_status(rule_view(info, refs), "modified", before)],
        "summary": summary,
    }
    ace_delta = ace - info.ace
    new_objects = sum(1 for existing, _, _ in creates.values() if existing is None)
    if kind == "compact_rule_field":
        title = (
            f"#{r.rule_index} {r.name}: {count_before} -> {count_after} address objects, "
            "same addresses"
        )
        priority = 40 if ace_delta <= -1000 else 30 if ace_delta < 0 else 15
        warnings: list[str] = []
    else:
        values = [row["value"] for rw in rewrites.values() for row in rw.rows if not row["exact"]]
        added = sum(rw.added for rw in rewrites.values())
        title = (
            f"#{r.rule_index} {r.name}: summarise {count_before} objects into "
            + ", ".join(values[:3])
            + ("…" if len(values) > 3 else "")
            + f" (+{added:,} addresses)"
        )
        priority = min(40, 20 + (count_before - count_after) // 2)
        warnings = ["summary_widens"]
        if summary["unclassified"]:
            warnings.append("summary_unclassified")
    return Draft(
        kind=kind,
        principle="ace_economy" if kind == "compact_rule_field" else "summarize_into_networks",
        title=title,
        priority=priority,
        display="split",
        deploy_cost=1 + new_objects,
        targets=[_rule_target(info)],
        preview=preview,
        policy_fmc_id=policy.fmc_id,
        ace_delta=ace_delta,
        score_delta=(score - old_score) if score is not None and old_score is not None else None,
        warnings=warnings,
        plan=_plan(build),
    )


def recommend_group_summaries(
    estate: Estate, infos: dict[int, RuleInfo], skip: set[str], taken: set[str] | None = None
) -> list[Draft]:
    """``summarize_network`` for network groups (``compact_group`` already does the exact
    part). ``infos``: every access / prefilter rule by database id; ``skip``: groups another
    recommendation already rewrites."""
    taken = taken_names(estate) if taken is None else taken
    cyclic = estate.cyclic_groups()
    drafts: list[Draft] = []
    for group in sorted(estate.objects.values(), key=lambda o: o.name):
        gid = group.fmc_id
        if group.kind != "network_group" or group.fixed or group.overridable:
            continue
        if gid in skip or gid in cyclic:
            continue
        refs = estate.members.get(gid, [])
        if not 2 <= len(refs) <= MAX_MEMBERS:
            continue
        holders = {gid} | _ancestors(estate, gid)
        users: set[int] = set().union(*(estate.rule_users.get(h, set()) for h in holders))
        if not users or any(rid not in infos for rid in users):
            continue  # unused, or under NAT / decryption / identity: never widened
        if any(estate.route_users[h] for h in holders):
            continue
        rw = _wide(estate, refs, taken)
        if rw is None:
            continue
        drafts.append(_group_draft(estate, infos, group, refs, rw, users))
    return drafts


def _group_draft(
    estate: Estate,
    infos: dict[int, RuleInfo],
    group: Obj,
    refs: list[Ref],
    rw: _Rewrite,
    users: set[int],
) -> Draft:
    old_leaves = estate.resolver.leaves(group.fmc_id).addresses
    new_leaves: set[str] = set()
    for ref in rw.refs:
        if ref.object_id is None and ref.literal is None:
            new_leaves.add(rw.creates[ref.name][2])
        elif ref.object_id is not None:
            new_leaves |= estate.resolver.leaves(ref.object_id).addresses
        elif ref.literal is not None:
            new_leaves |= literal_leaves(ref.literal, ref.literal_kind).addresses
    factors, _ = _ace_delta(estate, infos, group.fmc_id, set(old_leaves), new_leaves)
    ace_delta = round(sum(infos[rid].ace * (f - 1) for rid, f in factors.items()))

    def build(pb: Any) -> None:
        made = _make(estate, pb, rw.creates)
        pb.update_group(
            estate.obj_json(group), estate.refs_json(refs), _plan_refs(estate, rw.refs, made)
        )

    values = [row["value"] for row in rw.rows if not row["exact"]]
    new_objects = [
        {
            "id": None,
            "name": row["name"],
            "kind": "network",
            "value": row["value"],
            "members": row["members"],
            "status": "new",
        }
        for row in rw.rows
        if row["status"] == "new"
    ]
    preview: dict[str, Any] = {
        "objects": {
            "before": [
                {
                    "id": group.fmc_id,
                    "name": group.name,
                    "kind": group.kind,
                    "members": [r.label for r in refs],
                    "status": "unchanged",
                }
            ],
            "after": [
                {
                    "id": group.fmc_id,
                    "name": group.name,
                    "kind": group.kind,
                    "members": [r.label for r in rw.refs],
                    "status": "modified",
                },
                *new_objects,
            ],
        },
        "summary": _summary_preview({None: rw}, len(refs), len(rw.refs)),
        "affected_rules": {"total": len(users), "sample": estate.rule_sample(users)},
        # Every access policy whose rules use the group (the sample lists only some rules).
        "policies": estate.access_policies(users),
    }
    warnings = ["summary_widens", "external_references"]
    if rw.unclassified:
        warnings.append("summary_unclassified")
    return Draft(
        kind="summarize_network",
        principle="summarize_into_networks",
        title=(
            f"{group.name}: summarise {len(refs)} members into "
            + ", ".join(values[:3])
            + ("…" if len(values) > 3 else "")
            + f" (+{rw.added:,} addresses)"
        ),
        priority=min(40, 20 + (len(refs) - len(rw.refs)) // 2),
        display="split",
        deploy_cost=1 + len(new_objects),
        targets=[_object_target(group)],
        preview=preview,
        ace_delta=ace_delta,
        warnings=warnings,
        plan=_plan(build),
    )
