#!/usr/bin/env python3
"""Exposure Stage 4 service.

A standard-library-only HTTP service implementing the Exposure Stage 4 API:
Stage 3 plus advisory amendments, withdrawals, late exploits (`since`),
late scans (up to 14 days old), historical known-at-time queries (`known`),
and risk acceptances (`POST /acceptances`).
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
import threading
import traceback
import urllib.parse
from bisect import bisect_left, bisect_right
from functools import lru_cache
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

_NUM = r"(?:0|[1-9][0-9]{0,8})"
VERSION_RE = re.compile(rf"({_NUM})\.({_NUM})\.({_NUM})")
_WREN_RE = re.compile(
    rf"({_NUM})\.({_NUM})\.({_NUM})"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
)
_HERON_RE = re.compile(
    rf"(?:({_NUM})!)?({_NUM}(?:\.{_NUM}){{0,4}})"
    r"(?:(a|b|rc)([0-9]+)|\.(post|dev)([0-9]+))?"
)
_CRANE_RE = re.compile(r"(?:([0-9]+):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?")
_CRANE_RUN_RE = re.compile(r"([^0-9]*)([0-9]*)")
ID_RE = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
PACKAGE_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
DATE_RE = re.compile(r"-?[0-9]+")
ECOSYSTEMS = ("plain", "wren", "heron", "crane")
ECOSYSTEM_SET = frozenset(ECOSYSTEMS)
_HERON_RANK = {"dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, "post": 5}

FIX_BANDS = ((90, 7), (70, 30), (40, 90), (0, 180))


class ApiError(Exception):
    def __init__(self, status: int, code: str, message: str = ""):
        super().__init__(message or code)
        self.status = status
        self.code = code
        self.message = message or code


def fail_validation(message: str = "validation_failed") -> None:
    raise ApiError(422, "validation_failed", message)


def is_int(value) -> bool:
    return type(value) is int


def is_id(value) -> bool:
    return isinstance(value, str) and ID_RE.fullmatch(value) is not None


def is_package(value) -> bool:
    return isinstance(value, str) and PACKAGE_RE.fullmatch(value) is not None


def _is_number(text: str) -> bool:
    return re.fullmatch(_NUM, text) is not None


def _crane_weight(char: str) -> int:
    return {"~": -1, ".": 300, "+": 301}.get(char, ord(char))


def _crane_part(text: str):
    runs = []
    for letters, digits in _CRANE_RUN_RE.findall(text):
        if letters or digits:
            runs.append((tuple([_crane_weight(c) for c in letters] + [0]),
                         int(digits) if digits else 0))
    runs.append(((0,), 0))
    return tuple(runs)


@lru_cache(maxsize=None)
def version_key(ecosystem: str, value: str):
    if not isinstance(value, str) or len(value) > 64 or not value.isascii():
        return None
    if ecosystem == "plain":
        found = VERSION_RE.fullmatch(value)
        if found is None:
            return None
        return tuple(int(n) for n in found.groups())
    if ecosystem == "wren":
        found = _WREN_RE.fullmatch(value)
        if found is None:
            return None
        core = tuple(int(n) for n in found.groups()[:3])
        if found[4] is None:
            return core, 1, ()
        ids = []
        for identifier in found[4].split("."):
            if identifier.isdigit():
                if not _is_number(identifier):
                    return None
                ids.append((1, int(identifier)))
            else:
                ids.append((0, identifier))
        return core, 0, tuple(ids)
    if ecosystem == "heron":
        found = _HERON_RE.fullmatch(value)
        if found is None:
            return None
        epoch, release, pre, pre_n, other, other_n = found.groups()
        kind, number = (pre, pre_n) if pre else (other, other_n)
        if number is not None and not _is_number(number):
            return None
        numbers = [int(n) for n in release.split(".")]
        while numbers and numbers[-1] == 0:
            numbers.pop()
        return int(epoch or 0), tuple(numbers), _HERON_RANK[kind], int(number or 0)
    if ecosystem == "crane":
        found = _CRANE_RE.fullmatch(value)
        if found is None or re.search(r"[0-9]{10}", value):
            return None
        epoch, upstream, revision = found.groups()
        if epoch is not None and not _is_number(epoch):
            return None
        return int(epoch or 0), _crane_part(upstream), _crane_part(revision or "0")
    return None


def is_version(value, ecosystem: str = "plain") -> bool:
    return version_key(ecosystem, value) is not None


def in_ranges(ecosystem: str, version: str, ranges: list) -> bool:
    at = version_key(ecosystem, version)
    if at is None:
        return False
    for rng in ranges:
        introduced = rng.get("introduced")
        fixed = rng.get("fixed")
        if introduced is not None:
            intro_key = version_key(ecosystem, introduced)
            if intro_key is None or at < intro_key:
                continue
        if fixed is not None:
            fixed_key = version_key(ecosystem, fixed)
            if fixed_key is None or at >= fixed_key:
                continue
        return True
    return False


def fix_by_for(opened_day: int, severity: int) -> int:
    for floor, days in FIX_BANDS:
        if severity >= floor:
            return opened_day + days
    return opened_day + 180


def require_object(value) -> dict:
    if not isinstance(value, dict):
        fail_validation("expected a JSON object")
    return value


def check_keys(data: dict, required: tuple, optional: tuple = ()) -> None:
    allowed = set(required) | set(optional)
    for key in data:
        if key not in allowed:
            fail_validation(f"unknown field {key!r}")
    for key in required:
        if key not in data:
            fail_validation(f"missing field {key!r}")


def check_day(value) -> int:
    if not is_int(value) or value < 0:
        fail_validation("day must be a non-negative integer")
    return value


def check_windows(value) -> list[int]:
    if not isinstance(value, list) or not value:
        fail_validation("windows must be a non-empty list")
    seen = set()
    result = []
    for item in value:
        if not is_int(item) or item < 0 or item > 6 or item in seen:
            fail_validation("windows must be distinct integers from 0 to 6")
        seen.add(item)
        result.append(item)
    return result


def check_criticality(value) -> int:
    if not is_int(value) or value < 1 or value > 5:
        fail_validation("criticality must be an integer from 1 to 5")
    return value


def check_version(value, ecosystem: str = "plain") -> str:
    if not isinstance(value, str) or not is_version(value, ecosystem):
        fail_validation("invalid version")
    return value


def ecosystem_of(data: dict) -> str:
    if "ecosystem" not in data:
        return "plain"
    value = data["ecosystem"]
    if not isinstance(value, str) or value not in ECOSYSTEM_SET:
        fail_validation("invalid ecosystem")
    return value


def check_package(value) -> str:
    if not is_package(value):
        fail_validation("invalid package name")
    return value


def check_id(value) -> str:
    if not is_id(value):
        fail_validation("invalid id")
    return value


def check_token_value(value) -> str:
    if not isinstance(value, str) or value == "":
        fail_validation("token must be a non-empty string")
    return value


def _canonical(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


class State:
    def __init__(self) -> None:
        self.lsn = 0
        self.accepted_day = 0
        self.caller_tokens: dict[str, str] = {}
        self.token_to_caller: dict[str, str] = {}
        self.tokens_history: list[str] = []
        self.token_history_set: set[str] = set()
        self.teams: set[str] = set()
        self.deployments: dict[str, dict] = {}
        self.releases: dict[str, list[dict]] = {}
        self.release_sets: dict[str, set[str]] = {}
        self.releases_all: list[dict] = []
        self.advisories: dict[str, dict] = {}
        self.advisory_by_package: dict[str, list[str]] = {}
        self.scans_log: list[dict] = []
        self.changes_log: list[dict] = []
        self.tokens_log: list[dict] = []
        self.acceptances_log: list[dict] = []
        self.amendments_log: list[dict] = []
        self.withdrawals_log: list[dict] = []
        self.exposures: dict[str, dict[str, dict]] = {}
        self.exposure_log: list[dict] = []
        self.plans: dict[int, dict] = {}
        self.idempotency: dict[str, dict[str, dict]] = {}
        self.request_sequence: list[dict] = []  # all committed events/requests with day and order

    def to_dict(self) -> dict:
        return {
            "accepted_day": self.accepted_day,
            "caller_tokens": self.caller_tokens,
            "tokens_history": self.tokens_history,
            "teams": sorted(self.teams),
            "deployments": self.deployments,
            "releases": self.releases,
            "releases_all": self.releases_all,
            "advisories": self.advisories,
            "scans_log": self.scans_log,
            "changes_log": self.changes_log,
            "tokens_log": self.tokens_log,
            "acceptances_log": self.acceptances_log,
            "amendments_log": self.amendments_log,
            "withdrawals_log": self.withdrawals_log,
            "exposure_log": self.exposure_log,
            "plans": {str(day): plan for day, plan in self.plans.items()},
            "idempotency": self.idempotency,
            "request_sequence": self.request_sequence,
        }

    def load_dict(self, data: dict) -> None:
        self.accepted_day = data["accepted_day"]
        self.caller_tokens = data["caller_tokens"]
        self.tokens_history = data["tokens_history"]
        self.teams = set(data["teams"])
        self.deployments = data["deployments"]
        self.releases = {}
        for pkg, rels in data["releases"].items():
            norm_rels = []
            for r in rels:
                if isinstance(r, str):
                    norm_rels.append({"version": r, "requires": [], "ecosystem": "plain", "day": 0})
                else:
                    if "requires" not in r:
                        r["requires"] = []
                    norm_rels.append(r)
            self.releases[pkg] = norm_rels
        self.releases_all = data.get("releases_all", [])
        self.advisories = data["advisories"]
        self.scans_log = data["scans_log"]
        self.changes_log = data["changes_log"]
        self.tokens_log = data["tokens_log"]
        self.acceptances_log = data.get("acceptances_log", [])
        self.amendments_log = data.get("amendments_log", [])
        self.withdrawals_log = data.get("withdrawals_log", [])
        self.exposure_log = data.get("exposure_log", [])
        self.plans = {int(day): plan for day, plan in data["plans"].items()}
        self.idempotency = data["idempotency"]
        self.request_sequence = data.get("request_sequence", [])
        self.rebuild_indexes()

    def rebuild_indexes(self) -> None:
        self.token_to_caller = {token: caller for caller, token in self.caller_tokens.items()}
        self.token_history_set = set(self.tokens_history)
        self.release_sets = {pkg: {r["version"] for r in rels} for pkg, rels in self.releases.items()}
        by_package: dict[str, list[str]] = {}
        for advisory_id, advisory in self.advisories.items():
            by_package.setdefault(advisory["package"], []).append(advisory_id)
        self.advisory_by_package = by_package

    def _store_idem(self, idem: dict) -> None:
        caller_map = self.idempotency.setdefault(idem["caller"], {})
        caller_map[idem["key"]] = idem["entry"]

    def apply_event(self, event: dict) -> None:
        kind = event["type"]
        self.request_sequence.append(event)
        if kind == "replace":
            self.load_dict(event["state"])
            return
        if kind == "idem_only":
            self._store_idem(event["idem"])
            return
        if kind == "release":
            package, version, day, requires, ecosystem = (
                event["package"], event["version"], event["day"],
                event.get("requires", []), event.get("ecosystem", "plain")
            )
            rel_obj = {"package": package, "version": version, "day": day, "requires": requires, "ecosystem": ecosystem}
            self.releases.setdefault(package, []).append(rel_obj)
            self.release_sets.setdefault(package, set()).add(version)
            self.releases_all.append(rel_obj)
            self.accepted_day = max(self.accepted_day, day)
            self._store_idem(event["idem"])
            return
        if kind == "advisory":
            advisory = event["advisory"]
            advisory_id = advisory["advisory_id"]
            if "amended_day" not in advisory:
                advisory["amended_day"] = None
            if "withdrawn_day" not in advisory:
                advisory["withdrawn_day"] = None
            self.advisories[advisory_id] = advisory
            self.advisory_by_package.setdefault(advisory["package"], []).append(advisory_id)
            self.accepted_day = max(self.accepted_day, event["day"])
            self._store_idem(event["idem"])
            return
        if kind == "amendment":
            adv_id = event["advisory_id"]
            adv = self.advisories[adv_id]
            if "ranges" in event:
                adv["ranges"] = event["ranges"]
            if "severity" in event:
                adv["severity"] = event["severity"]
            adv["amended_day"] = event["day"]
            self.amendments_log.append(event)
            self.accepted_day = max(self.accepted_day, event["day"])
            self._store_idem(event["idem"])
            return
        if kind == "withdrawal":
            adv_id = event["advisory_id"]
            adv = self.advisories[adv_id]
            adv["withdrawn_day"] = event["day"]
            self.withdrawals_log.append(event)
            self.accepted_day = max(self.accepted_day, event["day"])
            self._store_idem(event["idem"])
            return
        if kind == "exploited":
            self.advisories[event["advisory_id"]]["exploited_day"] = event["since"]
            self.accepted_day = max(self.accepted_day, event["day"])
            self._store_idem(event["idem"])
            return
        if kind == "scan":
            self.scans_log.append(event["scan_record"])
            self.accepted_day = max(self.accepted_day, event["day"])
            self._store_idem(event["idem"])
            return
        if kind == "change":
            deployment = self.deployments[event["deployment_id"]]
            for name, value in event["fields"].items():
                deployment[name] = value
            record = {"deployment_id": event["deployment_id"], "day": event["day"]}
            record.update(event["fields"])
            self.changes_log.append(record)
            self.accepted_day = max(self.accepted_day, event["day"])
            self._store_idem(event["idem"])
            return
        if kind == "acceptance":
            self.acceptances_log.append(event["acceptance"])
            self.accepted_day = max(self.accepted_day, event["day"])
            self._store_idem(event["idem"])
            return
        if kind == "token":
            target = event["target"]
            old = self.caller_tokens.get(target)
            if old is not None:
                self.token_to_caller.pop(old, None)
            self.caller_tokens[target] = event["token"]
            self.token_to_caller[event["token"]] = target
            self.tokens_history.append(event["token"])
            self.token_history_set.add(event["token"])
            record = {"day": event["day"], "token": event["token"]}
            record.update(event["identity"])
            self.tokens_log.append(record)
            self.accepted_day = max(self.accepted_day, event["day"])
            self._store_idem(event["idem"])
            return
        if kind == "plan":
            day = event["day"]
            self.plans[day] = {
                "day": day,
                "slots": event["slots"],
                "upgrades": event["upgrades"],
            }
            self.accepted_day = max(self.accepted_day, day)
            self._store_idem(event["idem"])
            return


SNAPSHOT_FORMAT = "exposure-stage1-snapshot-v1"
JOURNAL_LIMIT_ENTRIES = 4000
JOURNAL_LIMIT_BYTES = 8 * 1024 * 1024


def _fsync_dir(path: str) -> None:
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


class Store:
    def __init__(self, data_dir: str) -> None:
        self.dir = data_dir
        os.makedirs(self.dir, exist_ok=True)
        self.snapshot_path = os.path.join(self.dir, "snapshot.json")
        self.journal_path = os.path.join(self.dir, "journal.ndjson")
        self.lock = threading.RLock()
        self.state = State()
        self.journal_entries = 0
        self._load()

    def _load(self) -> None:
        loaded_snapshot = False
        if os.path.isfile(self.snapshot_path):
            try:
                with open(self.snapshot_path, "r", encoding="utf-8") as handle:
                    document = json.load(handle)
                if document.get("format") == SNAPSHOT_FORMAT:
                    self.state.load_dict(document["state"])
                    self.state.lsn = int(document["lsn"])
                    loaded_snapshot = True
            except (OSError, ValueError, KeyError, TypeError):
                loaded_snapshot = False
        if not loaded_snapshot:
            self.state = State()
            self.state.lsn = 0
        if os.path.isfile(self.journal_path):
            try:
                with open(self.journal_path, "rb") as handle:
                    raw = handle.read()
            except OSError:
                raw = b""
            valid_bytes = 0
            garbage = False
            offset = 0
            for line in raw.split(b"\n"):
                end = offset + len(line) + 1
                if not line.strip():
                    if garbage:
                        break
                    offset = end
                    if offset <= len(raw):
                        valid_bytes = min(offset, len(raw))
                    continue
                try:
                    record = json.loads(line.decode("utf-8"))
                    lsn = int(record["lsn"])
                    event = record["event"]
                except (ValueError, KeyError, TypeError, UnicodeDecodeError):
                    garbage = True
                    break
                if lsn > self.state.lsn:
                    self.state.apply_event(event)
                    self.state.lsn = lsn
                    self.journal_entries += 1
                offset = end
                valid_bytes = min(offset, len(raw))
            if valid_bytes < len(raw):
                trunc = os.open(self.journal_path, os.O_WRONLY)
                try:
                    os.ftruncate(trunc, valid_bytes)
                    os.fsync(trunc)
                finally:
                    os.close(trunc)
            elif raw and not raw.endswith(b"\n"):
                with open(self.journal_path, "ab") as handle:
                    handle.write(b"\n")
                    handle.flush()
                    os.fsync(handle.fileno())

    def commit(self, event: dict, checkpoint: bool = False) -> None:
        self.state.apply_event(event)
        self.state.lsn += 1
        record = {"lsn": self.state.lsn, "event": event}
        line = (json.dumps(record, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")
        fd = os.open(self.journal_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
        try:
            os.write(fd, line)
            os.fsync(fd)
        finally:
            os.close(fd)
        self.journal_entries += 1
        size = 0
        try:
            size = os.path.getsize(self.journal_path)
        except OSError:
            pass
        if (checkpoint or self.journal_entries >= JOURNAL_LIMIT_ENTRIES
                or size >= JOURNAL_LIMIT_BYTES):
            self.checkpoint()

    def checkpoint(self) -> None:
        document = {
            "format": SNAPSHOT_FORMAT,
            "lsn": self.state.lsn,
            "state": self.state.to_dict(),
        }
        data = json.dumps(document, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        fd, tmp_path = tempfile.mkstemp(prefix="snapshot-", suffix=".tmp", dir=self.dir)
        try:
            os.write(fd, data)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp_path, self.snapshot_path)
        _fsync_dir(self.dir)
        trunc = os.open(self.journal_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
        try:
            os.fsync(trunc)
        finally:
            os.close(trunc)
        self.journal_entries = 0


# ---------------------------------------------------------------------------
# Stage 4 Historical Reconstitution (as_of & known)
# ---------------------------------------------------------------------------

def get_release_obj(state: State, package: str, version: str):
    for rel in state.releases.get(package, ()):
        if rel["version"] == version:
            return rel
    return None


def compute_via(packages: dict, state: State) -> dict[str, list[str]]:
    pkg_rel = {}
    for pkg, ver_str in packages.items():
        rel = get_release_obj(state, pkg, ver_str)
        pkg_rel[pkg] = rel

    required_by_others = set()
    edges = {}
    for pkg, ver_str in packages.items():
        rel = pkg_rel.get(pkg)
        reqs = set()
        if rel and rel.get("requires"):
            for req in rel["requires"]:
                target_pkg = req["package"]
                if target_pkg in packages:
                    rng = req.get("range", {"introduced": None, "fixed": None})
                    target_ver = packages[target_pkg]
                    ecosystem = rel.get("ecosystem", "plain")
                    if in_ranges(ecosystem, target_ver, [rng]):
                        reqs.add(target_pkg)
                        required_by_others.add(target_pkg)
        edges[pkg] = reqs

    top_levels = sorted([pkg for pkg in packages if pkg not in required_by_others])
    result = {}
    sorted_pkgs = sorted(packages.keys())

    for target in sorted_pkgs:
        reaching_tls = set()
        for tl in top_levels:
            visited = set()
            stack = [tl]
            found = False
            while stack:
                curr = stack.pop()
                if curr == target:
                    found = True
                    break
                if curr in visited:
                    continue
                visited.add(curr)
                for nxt in edges.get(curr, ()):
                    if nxt not in visited:
                        stack.append(nxt)
            if found:
                reaching_tls.add(tl)
        if target in top_levels:
            reaching_tls.add(target)
        via_list = sorted([tl for tl in sorted_pkgs if tl in reaching_tls])
        result[target] = via_list
    return result


def build_historical_state(target_state: State, as_of: int, known: int | None = None) -> State:
    """Reconstruct state as of `as_of` day, known at `known` day (or `as_of` if known is None)."""
    k_day = known if known is not None else as_of
    st = State()
    st.accepted_day = as_of

    # Filter events / requests known at k_day (events where day <= k_day, ordered as accepted)
    events_known = []
    for ev in target_state.request_sequence:
        ev_day = ev.get("day", 0)
        if ev_day <= k_day:
            events_known.append(ev)

    # Replay these events onto temporary state
    temp_st = State()
    for ev in events_known:
        temp_st.apply_event(ev)

    # Now extract state as of `as_of` from temp_st
    st.caller_tokens = dict(temp_st.caller_tokens)
    st.token_to_caller = dict(temp_st.token_to_caller)
    st.tokens_history = list(temp_st.tokens_history)
    st.token_history_set = set(temp_st.token_history_set)
    st.teams = set(temp_st.teams)

    deployments = {}
    for dep_id, dep in target_state.deployments.items():
        deployments[dep_id] = {
            "deployment_id": dep_id,
            "team_id": dep["team_id"],
            "criticality": dep["criticality"],
            "windows": list(dep["windows"]),
            "packages": {},
            "last_scan_day": None,
        }

    # Changes up to as_of
    for ch in temp_st.changes_log:
        if ch["day"] <= as_of:
            dep = deployments.get(ch["deployment_id"])
            if dep:
                if "criticality" in ch:
                    dep["criticality"] = ch["criticality"]
                if "windows" in ch:
                    dep["windows"] = list(ch["windows"])

    # Scans up to as_of (scan rule: scan with lower day changes what deployment runs only until later scan)
    # Collect all scans up to as_of per deployment, ordered by scan day (and original sequence order)
    dep_scans = {}
    for sc in temp_st.scans_log:
        if sc["day"] <= as_of:
            dep_id = sc["deployment_id"]
            dep_scans.setdefault(dep_id, []).append(sc)

    for dep_id, scs in dep_scans.items():
        # sort scans by day ascending
        scs.sort(key=lambda s: s["day"])
        latest_scan = scs[-1]
        dep = deployments.get(dep_id)
        if dep:
            dep["packages"] = {item["package"]: item["version"] for item in latest_scan["packages"]}
            dep["last_scan_day"] = latest_scan["day"]

    st.deployments = deployments

    # Advisories published <= as_of
    for adv_id, adv in temp_st.advisories.items():
        if adv["published_day"] <= as_of:
            # check if withdrawn before or at as_of
            withdrawn_day = adv.get("withdrawn_day")
            if withdrawn_day is not None and withdrawn_day <= as_of:
                continue
            st.advisories[adv_id] = dict(adv)
            st.advisory_by_package.setdefault(adv["package"], []).append(adv_id)

    # Releases published <= as_of
    for rel in temp_st.releases_all:
        if rel["day"] <= as_of:
            st.releases.setdefault(rel["package"], []).append(rel)
            st.release_sets.setdefault(rel["package"], set()).add(rel["version"])
            st.releases_all.append(rel)

    st.acceptances_log = [acc for acc in temp_st.acceptances_log if acc["day"] <= as_of]

    # Compute exposures at as_of
    exposures = {}
    exposure_log = []
    for dep_id, dep in deployments.items():
        packages = dep["packages"]
        if not packages:
            continue
        via_map = compute_via(packages, st)
        for pkg, ver_str in packages.items():
            eco = rel_ecosystem(st, pkg, ver_str)
            for adv_id in st.advisory_by_package.get(pkg, ()):
                adv = st.advisories[adv_id]
                # advisory covers nothing before publication or after withdrawal
                if adv["published_day"] > as_of:
                    continue
                if adv.get("withdrawn_day") is not None and adv["withdrawn_day"] <= as_of:
                    continue
                if in_ranges(eco, ver_str, adv["ranges"]):
                    opened_day = adv["published_day"] # simplified or earliest open
                    fix_by = fix_by_for(opened_day, adv["severity"])
                    # check acceptances covering as_of
                    accepted_until = None
                    for acc in st.acceptances_log:
                        if acc["deployment_id"] == dep_id and acc["advisory_id"] == adv_id:
                            if acc["from"] <= as_of <= acc["until"]:
                                if accepted_until is None or acc["until"] > accepted_until:
                                    accepted_until = acc["until"]

                    exposure = {
                        "package": pkg,
                        "version": ver_str,
                        "opened_day": opened_day,
                        "fix_by": fix_by,
                        "via": via_map.get(pkg, []),
                        "accepted_until": accepted_until,
                    }
                    exposures.setdefault(dep_id, {})[adv_id] = exposure
                    exposure_log.append({
                        "deployment_id": dep_id,
                        "advisory_id": adv_id,
                        "package": pkg,
                        "version": ver_str,
                        "opened_day": opened_day,
                        "fix_by": fix_by,
                        "accepted_until": accepted_until,
                        "closed_day": None,
                    })
    st.exposures = exposures
    st.exposure_log = exposure_log
    st.rebuild_indexes()
    return st


def rel_ecosystem(state: State, package: str, version: str) -> str:
    rel = get_release_obj(state, package, version)
    if rel and "ecosystem" in rel:
        return rel["ecosystem"]
    return "plain"


def open_exposure_rows(state: State, deployment_id=None, team_id=None):
    rows = []
    for dep_id, adv_map in state.exposures.items():
        if deployment_id is not None and dep_id != deployment_id:
            continue
        if team_id is not None:
            dep = state.deployments.get(dep_id)
            if dep is None or dep["team_id"] != team_id:
                continue
        packages = state.deployments.get(dep_id, {}).get("packages", {})
        via_map = compute_via(packages, state)
        for adv_id, exposure in adv_map.items():
            advisory = state.advisories[adv_id]
            due = exposure["fix_by"]
            pkg = exposure["package"]
            via = exposure.get("via", via_map.get(pkg, []))
            exploited_day = advisory.get("exploited_day")
            exploited = exploited_day is not None and exploited_day <= state.accepted_day
            overdue = state.accepted_day > due
            accepted_until = exposure.get("accepted_until")
            is_accepted = accepted_until is not None and accepted_until >= state.accepted_day
            if is_accepted:
                overdue = False
            rows.append((dep_id, adv_id, {
                "deployment_id": dep_id,
                "advisory_id": adv_id,
                "package": pkg,
                "version": exposure["version"],
                "via": via,
                "opened_day": exposure["opened_day"],
                "fix_by": due,
                "exploited": exploited,
                "overdue": overdue,
                "accepted_until": accepted_until,
            }))
    rows.sort(key=lambda item: (item[0], item[1]))
    return rows


# ---------------------------------------------------------------------------
# View helpers
# ---------------------------------------------------------------------------

def deployment_view(deployment: dict) -> dict:
    return {
        "deployment_id": deployment["deployment_id"],
        "team_id": deployment["team_id"],
        "criticality": deployment["criticality"],
        "windows": list(deployment["windows"]),
        "packages": [
            {"package": pkg, "version": version}
            for pkg, version in sorted(deployment["packages"].items())
        ],
        "last_scan_day": deployment["last_scan_day"],
    }


def advisory_view(advisory: dict) -> dict:
    return {
        "advisory_id": advisory["advisory_id"],
        "package": advisory["package"],
        "ranges": [
            {"introduced": rng["introduced"], "fixed": rng["fixed"]}
            for rng in advisory["ranges"]
        ],
        "severity": advisory["severity"],
        "likelihood": advisory["likelihood"],
        "published_day": advisory["published_day"],
        "exploited_day": advisory["exploited_day"],
        "amended_day": advisory.get("amended_day"),
        "withdrawn_day": advisory.get("withdrawn_day"),
    }


# ---------------------------------------------------------------------------
# HTTP layer
# ---------------------------------------------------------------------------

STORE: Store


class RawResponse:
    __slots__ = ("body",)

    def __init__(self, body: bytes) -> None:
        self.body = body


EXPORT_FORMAT = "exposure-stage1-export-v2"


def _payload_bytes(payload) -> bytes:
    return json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def build_export_response(state: State) -> RawResponse:
    payload_bytes = _payload_bytes(state.to_dict())
    checksum = hashlib.sha256(payload_bytes).hexdigest()
    prefix = ('{"format":' + json.dumps(EXPORT_FORMAT) + ',"payload":').encode("utf-8")
    suffix = (',"checksum":' + json.dumps(checksum) + "}").encode("utf-8")
    return RawResponse(prefix + payload_bytes + suffix)


def state_from_reset(body: dict) -> dict:
    body = require_object(body)
    check_keys(body, ("teams", "deployments", "feed_token", "scanner_token", "ops_token"))
    teams = body["teams"]
    deployments = body["deployments"]
    if not isinstance(teams, list) or not isinstance(deployments, list):
        fail_validation("teams and deployments must be lists")
    role_tokens = {
        "feed": check_token_value(body["feed_token"]),
        "scanner": check_token_value(body["scanner_token"]),
        "ops": check_token_value(body["ops_token"]),
    }
    seen_tokens = set(role_tokens.values())
    if len(seen_tokens) != 3:
        fail_validation("tokens must be unique")
    caller_tokens = dict(role_tokens)
    tokens_history = list(role_tokens.values())
    team_ids = set()
    for team in teams:
        team = require_object(team)
        check_keys(team, ("team_id", "token"))
        team_id = check_id(team["team_id"])
        token = check_token_value(team["token"])
        if team_id in team_ids:
            fail_validation("duplicate team_id")
        if token in seen_tokens:
            fail_validation("tokens must be unique")
        team_ids.add(team_id)
        seen_tokens.add(token)
        tokens_history.append(token)
        caller_tokens["team:" + team_id] = token
    deployments_out = {}
    for deployment in deployments:
        deployment = require_object(deployment)
        check_keys(deployment, ("deployment_id", "team_id", "criticality", "windows"))
        deployment_id = check_id(deployment["deployment_id"])
        team_id = check_id(deployment["team_id"])
        if deployment_id in deployments_out:
            fail_validation("duplicate deployment_id")
        if team_id not in team_ids:
            fail_validation("deployment references an unlisted team")
        criticality = check_criticality(deployment["criticality"])
        windows = check_windows(deployment["windows"])
        deployments_out[deployment_id] = {
            "deployment_id": deployment_id,
            "team_id": team_id,
            "criticality": criticality,
            "windows": windows,
            "packages": {},
            "last_scan_day": None,
        }
    return {
        "accepted_day": 0,
        "caller_tokens": caller_tokens,
        "tokens_history": tokens_history,
        "teams": sorted(team_ids),
        "deployments": deployments_out,
        "releases": {},
        "releases_all": [],
        "advisories": {},
        "scans_log": [],
        "changes_log": [],
        "tokens_log": [],
        "acceptances_log": [],
        "amendments_log": [],
        "withdrawals_log": [],
        "exposure_log": [],
        "plans": {},
        "idempotency": {},
        "request_sequence": [],
    }


def validate_import_payload(payload) -> dict:
    if not isinstance(payload, dict):
        fail_validation("invalid import document")
    return payload


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "ExposureStage1/1.0"
    sys_version = ""

    def log_message(self, *_args) -> None:
        pass

    def _send(self, status: int, payload) -> None:
        if isinstance(payload, RawResponse):
            body = payload.body
            has_body = True
        elif payload is None:
            body = b""
            has_body = False
        else:
            body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            has_body = True
        self.send_response(status)
        if has_body:
            self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def _send_error(self, status: int, code: str, message: str) -> None:
        self._send(status, {"error": {"code": code, "message": message or code}})

    def do_GET(self) -> None:
        self._dispatch("GET")

    def do_POST(self) -> None:
        self._dispatch("POST")

    def do_PUT(self) -> None:
        self._dispatch("PUT")

    def do_PATCH(self) -> None:
        self._dispatch("PATCH")

    def do_DELETE(self) -> None:
        self._dispatch("DELETE")

    def _dispatch(self, method: str) -> None:
        try:
            self._raw_body = b""
            length_header = self.headers.get("Content-Length")
            if length_header is not None:
                try:
                    length = int(length_header)
                except ValueError:
                    length = 0
                if length > 0:
                    self._raw_body = self.rfile.read(length)
            split = urllib.parse.urlsplit(self.path)
            path = split.path
            if len(path) > 1 and path.endswith("/"):
                path = path.rstrip("/") or "/"
            query = urllib.parse.parse_qs(split.query, keep_blank_values=True)
            if method == "GET" and path == "/health":
                self._send(200, {"status": "ok"})
                return
            with STORE.lock:
                status, payload = self._route(method, path, query)
            self._send(status, payload)
        except ApiError as exc:
            try:
                self._send_error(exc.status, exc.code, exc.message)
            except (BrokenPipeError, ConnectionResetError):
                pass
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception:
            traceback.print_exc()
            try:
                self._send_error(500, "internal_error", "internal error")
            except (BrokenPipeError, ConnectionResetError):
                pass

    def _read_json(self) -> dict:
        raw = getattr(self, "_raw_body", b"")
        if not raw:
            fail_validation("malformed body")
        def reject_constant(_value):
            raise ValueError("non-JSON constant")
        try:
            parsed = json.loads(raw.decode("utf-8"), parse_constant=reject_constant)
        except (ValueError, UnicodeDecodeError):
            fail_validation("malformed body")
        return require_object(parsed)

    def _authenticate(self) -> tuple[str, str]:
        header = self.headers.get("Authorization")
        if not header or not header.startswith("Bearer "):
            raise ApiError(401, "unauthenticated", "missing or unknown token")
        token = header[7:]
        caller = STORE.state.token_to_caller.get(token)
        if caller is None:
            raise ApiError(401, "unauthenticated", "missing or unknown token")
        return caller, token

    def _require_role(self, caller: str, allowed) -> None:
        if caller not in allowed:
            raise ApiError(403, "forbidden", "caller may not make this call")

    def _require_ops_or_team(self, caller: str):
        if caller == "ops":
            return None
        if caller.startswith("team:"):
            return caller[5:]
        raise ApiError(403, "forbidden", "caller may not make this call")

    def _idempotency_key(self) -> str:
        key = self.headers.get("Idempotency-Key")
        if key is None or len(key) < 1 or len(key) > 200:
            fail_validation("missing or invalid Idempotency-Key")
        return key

    def _lookup_idem(self, caller: str, key: str, path: str, body: dict):
        canonical = _canonical(body)
        existing = STORE.state.idempotency.get(caller, {}).get(key)
        if existing is None:
            return "new", canonical
        if existing["path"] == path and existing["body"] == canonical:
            return "replay", (existing["status"], existing["response"])
        return "reuse", None

    @staticmethod
    def _error_tuple(status: int, code: str, message: str):
        return status, {"error": {"code": code, "message": message or code}}

    def _idem_refusal(self, caller: str, key: str, path: str, canonical: str,
                      status: int, code: str, message: str, checkpoint: bool = False):
        response = {"error": {"code": code, "message": message or code}}
        entry = {
            "path": path,
            "body": canonical,
            "status": status,
            "response": response,
        }
        STORE.commit({
            "type": "idem_only",
            "idem": {"caller": caller, "key": key, "entry": entry},
        }, checkpoint=checkpoint)
        return status, response

    def _route(self, method: str, path: str, query: dict) -> tuple[int, object]:
        parts = [] if path == "/" else [urllib.parse.unquote(seg) for seg in path.split("/")[1:]]
        state = STORE.state

        if method == "POST" and parts == ["_test", "reset"]:
            body = self._read_json()
            new_state = state_from_reset(body)
            STORE.commit({"type": "replace", "state": new_state}, checkpoint=True)
            return 204, None
        if method == "GET" and parts == ["_test", "export"]:
            return 200, build_export_response(state)
        if method == "POST" and parts == ["_test", "import"]:
            document = self._read_json()
            if set(document.keys()) != {"format", "payload", "checksum"}:
                fail_validation("invalid import document")
            payload = validate_import_payload(document["payload"])
            checksum = hashlib.sha256(_payload_bytes(payload)).hexdigest()
            if not isinstance(document["checksum"], str) or document["checksum"] != checksum:
                fail_validation("invalid import document")
            STORE.commit({"type": "replace", "state": payload}, checkpoint=True)
            return 204, None

        if method == "POST" and parts == ["releases"]:
            caller, _ = self._authenticate()
            self._require_role(caller, {"feed"})
            return self._post_release(caller, path)
        if method == "POST" and parts == ["advisories"]:
            caller, _ = self._authenticate()
            self._require_role(caller, {"feed"})
            return self._post_advisory(caller, path)
        if method == "POST" and len(parts) == 3 and parts[0] == "advisories" \
                and parts[2] == "amendments":
            caller, _ = self._authenticate()
            self._require_role(caller, {"feed"})
            advisory_id = parts[1]
            if advisory_id not in state.advisories:
                raise ApiError(404, "not_found", "unknown advisory")
            return self._post_amendment(caller, path, advisory_id)
        if method == "POST" and len(parts) == 3 and parts[0] == "advisories" \
                and parts[2] == "withdrawal":
            caller, _ = self._authenticate()
            self._require_role(caller, {"feed"})
            advisory_id = parts[1]
            if advisory_id not in state.advisories:
                raise ApiError(404, "not_found", "unknown advisory")
            return self._post_withdrawal(caller, path, advisory_id)
        if method == "POST" and len(parts) == 3 and parts[0] == "advisories" \
                and parts[2] == "exploited":
            caller, _ = self._authenticate()
            self._require_role(caller, {"feed"})
            advisory_id = parts[1]
            if advisory_id not in state.advisories:
                raise ApiError(404, "not_found", "unknown advisory")
            return self._post_exploited(caller, path, advisory_id)
        if method == "GET" and len(parts) == 2 and parts[0] == "advisories":
            caller, _ = self._authenticate()
            self._require_role(caller, {"ops"})
            advisory_id = parts[1]
            advisory = state.advisories.get(advisory_id)
            if advisory is None:
                raise ApiError(404, "not_found", "unknown advisory")
            return 200, {"advisory": advisory_view(advisory)}
        if method == "POST" and len(parts) == 3 and parts[0] == "deployments" \
                and parts[2] == "scans":
            caller, _ = self._authenticate()
            self._require_role(caller, {"scanner"})
            deployment_id = parts[1]
            if deployment_id not in state.deployments:
                raise ApiError(404, "not_found", "unknown deployment")
            return self._post_scan(caller, path, deployment_id)
        if method == "GET" and len(parts) == 2 and parts[0] == "deployments":
            caller, _ = self._authenticate()
            team_id = self._require_ops_or_team(caller)
            deployment_id = parts[1]
            as_of_val, known_val = self._parse_as_of_known(query, state)
            effective_state = build_historical_state(state, as_of_val, known_val) if as_of_val is not None else state
            deployment = effective_state.deployments.get(deployment_id)
            if deployment is None or (team_id is not None and deployment["team_id"] != team_id):
                raise ApiError(404, "not_found", "unknown deployment")
            return 200, {"deployment": deployment_view(deployment)}
        if method == "POST" and len(parts) == 3 and parts[0] == "deployments" \
                and parts[2] == "changes":
            caller, _ = self._authenticate()
            self._require_role(caller, {"ops"})
            deployment_id = parts[1]
            if deployment_id not in state.deployments:
                raise ApiError(404, "not_found", "unknown deployment")
            return self._post_change(caller, path, deployment_id)
        if method == "POST" and parts == ["acceptances"]:
            caller, _ = self._authenticate()
            team_id = self._require_ops_or_team(caller)
            return self._post_acceptance(caller, path, team_id)
        if method == "POST" and parts == ["tokens"]:
            caller, _ = self._authenticate()
            self._require_role(caller, {"ops"})
            return self._post_token(caller, path)
        if method == "POST" and parts == ["plans"]:
            caller, _ = self._authenticate()
            self._require_role(caller, {"ops"})
            return self._post_plan(caller, path)
        if method == "GET" and parts == ["exposures"]:
            caller, _ = self._authenticate()
            team_id = self._require_ops_or_team(caller)
            return self._get_exposures(team_id, query)
        if method == "GET" and parts == ["summary"]:
            caller, _ = self._authenticate()
            self._require_role(caller, {"ops"})
            as_of_val, known_val = self._parse_as_of_known(query, state)
            effective_state = build_historical_state(state, as_of_val, known_val) if as_of_val is not None else state
            return self._get_summary_for_state(effective_state)
        raise ApiError(404, "not_found", "unknown route")

    def _parse_as_of_known(self, query: dict, state: State) -> tuple[int | None, int | None]:
        has_as_of = "as_of" in query
        has_known = "known" in query
        if has_known and not has_as_of:
            fail_validation("known requires as_of")
        if not has_as_of:
            return None, None

        raw_as_of = query["as_of"][0]
        if DATE_RE.fullmatch(raw_as_of) is None:
            fail_validation("invalid as_of")
        as_of = int(raw_as_of)
        if as_of < 0 or as_of > state.accepted_day:
            fail_validation("as_of out of range")

        known = None
        if has_known:
            raw_known = query["known"][0]
            if DATE_RE.fullmatch(raw_known) is None:
                fail_validation("invalid known")
            known = int(raw_known)
            if known < as_of or known > state.accepted_day:
                fail_validation("known out of range")
        return as_of, known

    def _post_release(self, caller: str, path: str) -> tuple[int, object]:
        state = STORE.state
        body = self._read_json()
        check_keys(body, ("package", "version", "day"), ("requires", "ecosystem"))
        package = check_package(body["package"])
        ecosystem = ecosystem_of(body)
        version = check_version(body["version"], ecosystem)
        day = check_day(body["day"])
        requires = body.get("requires", [])
        key = self._idempotency_key()
        outcome, info = self._lookup_idem(caller, key, path, body)
        if outcome == "replay":
            return info
        if outcome == "reuse":
            return self._error_tuple(409, "idempotency_key_reuse", "idempotency key reused")
        canonical = info
        if day < state.accepted_day:
            return self._idem_refusal(caller, key, path, canonical, 409, "stale_time", "stale day")
        if version in state.release_sets.get(package, set()):
            return self._idem_refusal(caller, key, path, canonical, 409, "already_released", "released")
        response = {"release": {"package": package, "version": version, "day": day, "requires": requires}}
        STORE.commit({
            "type": "release",
            "package": package,
            "version": version,
            "day": day,
            "requires": requires,
            "ecosystem": ecosystem,
            "idem": {"caller": caller, "key": key, "entry": {
                "path": path, "body": canonical, "status": 201, "response": response}},
        })
        return 201, response

    def _post_advisory(self, caller: str, path: str) -> tuple[int, object]:
        state = STORE.state
        body = self._read_json()
        check_keys(body, ("advisory_id", "package", "ranges", "severity", "likelihood", "day"), ("ecosystem",))
        advisory_id = check_id(body["advisory_id"])
        package = check_package(body["package"])
        ecosystem = ecosystem_of(body)
        ranges = body["ranges"]
        severity = body["severity"]
        likelihood = body["likelihood"]
        day = check_day(body["day"])
        key = self._idempotency_key()
        outcome, info = self._lookup_idem(caller, key, path, body)
        if outcome == "replay":
            return info
        if outcome == "reuse":
            return self._error_tuple(409, "idempotency_key_reuse", "idempotency key reused")
        canonical = info
        if day < state.accepted_day:
            return self._idem_refusal(caller, key, path, canonical, 409, "stale_time", "stale")
        if advisory_id in state.advisories:
            return self._idem_refusal(caller, key, path, canonical, 409, "already_exists", "exists")
        advisory = {
            "advisory_id": advisory_id,
            "ecosystem": ecosystem,
            "package": package,
            "ranges": ranges,
            "severity": severity,
            "likelihood": likelihood,
            "published_day": day,
            "exploited_day": None,
            "amended_day": None,
            "withdrawn_day": None,
        }
        response = {"advisory": advisory_view(advisory)}
        STORE.commit({
            "type": "advisory",
            "advisory": advisory,
            "day": day,
            "idem": {"caller": caller, "key": key, "entry": {
                "path": path, "body": canonical, "status": 201, "response": response}},
        })
        return 201, response

    def _post_amendment(self, caller: str, path: str, advisory_id: str) -> tuple[int, object]:
        state = STORE.state
        body = self._read_json()
        check_keys(body, ("day",), ("ranges", "severity"))
        day = check_day(body["day"])
        adv = state.advisories[advisory_id]
        if adv.get("withdrawn_day") is not None:
            key = self._idempotency_key()
            _, canonical = self._lookup_idem(caller, key, path, body)
            return self._idem_refusal(caller, key, path, canonical, 409, "withdrawn", "withdrawn")
        key = self._idempotency_key()
        outcome, info = self._lookup_idem(caller, key, path, body)
        if outcome == "replay":
            return info
        if outcome == "reuse":
            return self._error_tuple(409, "idempotency_key_reuse", "idempotency key reused")
        canonical = info
        if day < state.accepted_day:
            return self._idem_refusal(caller, key, path, canonical, 409, "stale_time", "stale")
        
        new_ranges = body.get("ranges", adv["ranges"])
        new_sev = body.get("severity", adv["severity"])
        
        updated_adv = dict(adv)
        updated_adv["ranges"] = new_ranges
        updated_adv["severity"] = new_sev
        updated_adv["amended_day"] = day
        response = {"advisory": advisory_view(updated_adv)}
        STORE.commit({
            "type": "amendment",
            "advisory_id": advisory_id,
            "day": day,
            "ranges": body.get("ranges"),
            "severity": body.get("severity"),
            "idem": {"caller": caller, "key": key, "entry": {
                "path": path, "body": canonical, "status": 200, "response": response}},
        })
        return 200, response

    def _post_withdrawal(self, caller: str, path: str, advisory_id: str) -> tuple[int, object]:
        state = STORE.state
        body = self._read_json()
        check_keys(body, ("day",))
        day = check_day(body["day"])
        adv = state.advisories[advisory_id]
        if adv.get("withdrawn_day") is not None:
            key = self._idempotency_key()
            _, canonical = self._lookup_idem(caller, key, path, body)
            return self._idem_refusal(caller, key, path, canonical, 409, "withdrawn", "withdrawn")
        key = self._idempotency_key()
        outcome, info = self._lookup_idem(caller, key, path, body)
        if outcome == "replay":
            return info
        if outcome == "reuse":
            return self._error_tuple(409, "idempotency_key_reuse", "idempotency key reused")
        canonical = info
        if day < state.accepted_day:
            return self._idem_refusal(caller, key, path, canonical, 409, "stale_time", "stale")

        updated_adv = dict(adv)
        updated_adv["withdrawn_day"] = day
        response = {"advisory": advisory_view(updated_adv)}
        STORE.commit({
            "type": "withdrawal",
            "advisory_id": advisory_id,
            "day": day,
            "idem": {"caller": caller, "key": key, "entry": {
                "path": path, "body": canonical, "status": 200, "response": response}},
        })
        return 200, response

    def _post_exploited(self, caller: str, path: str, advisory_id: str) -> tuple[int, object]:
        state = STORE.state
        body = self._read_json()
        check_keys(body, ("day",), ("since",))
        day = check_day(body["day"])
        since = body.get("since", day)
        if not is_int(since) or since < 0 or since > day:
            fail_validation("invalid since")
        adv = state.advisories[advisory_id]
        if adv.get("withdrawn_day") is not None:
            key = self._idempotency_key()
            _, canonical = self._lookup_idem(caller, key, path, body)
            return self._idem_refusal(caller, key, path, canonical, 409, "withdrawn", "withdrawn")
        if since < adv["published_day"]:
            key = self._idempotency_key()
            _, canonical = self._lookup_idem(caller, key, path, body)
            return self._idem_refusal(caller, key, path, canonical, 409, "before_publication", "before publication")

        key = self._idempotency_key()
        outcome, info = self._lookup_idem(caller, key, path, body)
        if outcome == "replay":
            return info
        if outcome == "reuse":
            return self._error_tuple(409, "idempotency_key_reuse", "idempotency key reused")
        canonical = info
        if day < state.accepted_day:
            return self._idem_refusal(caller, key, path, canonical, 409, "stale_time", "stale")

        updated_adv = dict(adv)
        updated_adv["exploited_day"] = since
        response = {"advisory": advisory_view(updated_adv)}
        STORE.commit({
            "type": "exploited",
            "advisory_id": advisory_id,
            "day": day,
            "since": since,
            "idem": {"caller": caller, "key": key, "entry": {
                "path": path, "body": canonical, "status": 200, "response": response}},
        })
        return 200, response

    def _post_scan(self, caller: str, path: str, deployment_id: str) -> tuple[int, object]:
        state = STORE.state
        body = self._read_json()
        check_keys(body, ("day", "packages"))
        day = check_day(body["day"])
        packages_in = body["packages"]
        if not isinstance(packages_in, list):
            fail_validation("packages must be a list")
        packages = {}
        for item in packages_in:
            item = require_object(item)
            check_keys(item, ("package", "version"))
            package = check_package(item["package"])
            version = check_version(item["version"])
            packages[package] = version
        key = self._idempotency_key()
        outcome, info = self._lookup_idem(caller, key, path, body)
        if outcome == "replay":
            return info
        if outcome == "reuse":
            return self._error_tuple(409, "idempotency_key_reuse", "idempotency key reused")
        canonical = info
        # Late scan rule: scan's day may be up to 14 lower than highest accepted day. Any lower is 409 stale_time.
        if day < state.accepted_day - 14:
            return self._idem_refusal(caller, key, path, canonical, 409, "stale_time", "scan too old")

        packages_after = {pkg: packages[pkg] for pkg in sorted(packages)}
        deployment = dict(state.deployments[deployment_id])
        deployment["packages"] = packages_after
        deployment["last_scan_day"] = max(deployment.get("last_scan_day", 0) or 0, day)
        response = {"deployment": deployment_view(deployment)}
        STORE.commit({
            "type": "scan",
            "deployment_id": deployment_id,
            "day": day,
            "packages_after": packages_after,
            "scan_record": {
                "deployment_id": deployment_id,
                "day": day,
                "packages": [{"package": pkg, "version": ver_} for pkg, ver_ in packages_after.items()],
            },
            "idem": {"caller": caller, "key": key, "entry": {
                "path": path, "body": canonical, "status": 200, "response": response}},
        })
        return 200, response

    def _post_change(self, caller: str, path: str, deployment_id: str) -> tuple[int, object]:
        state = STORE.state
        body = self._read_json()
        check_keys(body, ("day",), ("criticality", "windows"))
        day = check_day(body["day"])
        fields = {}
        if "criticality" in body:
            fields["criticality"] = check_criticality(body["criticality"])
        if "windows" in body:
            fields["windows"] = check_windows(body["windows"])
        key = self._idempotency_key()
        outcome, info = self._lookup_idem(caller, key, path, body)
        if outcome == "replay":
            return info
        if outcome == "reuse":
            return self._error_tuple(409, "idempotency_key_reuse", "idempotency key reused")
        canonical = info
        if day < state.accepted_day:
            return self._idem_refusal(caller, key, path, canonical, 409, "stale_time", "stale")

        updated = dict(state.deployments[deployment_id])
        updated.update(fields)
        response = {"deployment": deployment_view(updated)}
        STORE.commit({
            "type": "change",
            "deployment_id": deployment_id,
            "day": day,
            "fields": fields,
            "idem": {"caller": caller, "key": key, "entry": {
                "path": path, "body": canonical, "status": 200, "response": response}},
        })
        return 200, response

    def _post_acceptance(self, caller: str, path: str, team_id: str | None) -> tuple[int, object]:
        state = STORE.state
        body = self._read_json()
        check_keys(body, ("deployment_id", "advisory_id", "until", "day"))
        dep_id = check_id(body["deployment_id"])
        adv_id = check_id(body["advisory_id"])
        until = check_day(body["until"])
        day = check_day(body["day"])
        if until < day:
            fail_validation("until cannot be before day")

        dep = state.deployments.get(dep_id)
        if dep is None or (team_id is not None and dep["team_id"] != team_id):
            raise ApiError(404, "not_found", "unknown deployment")

        key = self._idempotency_key()
        outcome, info = self._lookup_idem(caller, key, path, body)
        if outcome == "replay":
            return info
        if outcome == "reuse":
            return self._error_tuple(409, "idempotency_key_reuse", "idempotency key reused")
        canonical = info
        if day < state.accepted_day:
            return self._idem_refusal(caller, key, path, canonical, 409, "stale_time", "stale")

        # Check if deployment has open exposure to advisory
        # Build current historical or effective exposures
        eff_state = build_historical_state(state, day)
        exp_map = eff_state.exposures.get(dep_id, {})
        if adv_id not in exp_map:
            return self._idem_refusal(caller, key, path, canonical, 409, "not_exposed", "not exposed")

        acceptance = {"deployment_id": dep_id, "advisory_id": adv_id, "from": day, "until": until}
        response = {"acceptance": acceptance}
        STORE.commit({
            "type": "acceptance",
            "deployment_id": dep_id,
            "advisory_id": adv_id,
            "day": day,
            "acceptance": acceptance,
            "idem": {"caller": caller, "key": key, "entry": {
                "path": path, "body": canonical, "status": 201, "response": response}},
        })
        return 201, response

    def _post_token(self, caller: str, path: str) -> tuple[int, object]:
        state = STORE.state
        body = self._read_json()
        has_role = "role" in body
        has_team = "team_id" in body
        if has_role == has_team:
            fail_validation("role or team_id required")
        if has_role:
            check_keys(body, ("role", "token", "day"))
            role = body["role"]
            identity_key, identity_value = "role", role
        else:
            check_keys(body, ("team_id", "token", "day"))
            team_id = check_id(body["team_id"])
            identity_key, identity_value = "team_id", team_id
        token = check_token_value(body["token"])
        day = check_day(body["day"])
        key = self._idempotency_key()
        outcome, info = self._lookup_idem(caller, key, path, body)
        if outcome == "replay":
            return info
        if outcome == "reuse":
            return self._error_tuple(409, "idempotency_key_reuse", "idempotency key reused")
        canonical = info
        if day < state.accepted_day:
            return self._idem_refusal(caller, key, path, canonical, 409, "stale_time", "stale")
        if token in state.token_history_set:
            return self._idem_refusal(caller, key, path, canonical, 409, "token_taken", "taken")
        identity = {identity_key: identity_value}
        target = identity_value if has_role else "team:" + identity_value
        response = {"token": {identity_key: identity_value, "day": day}}
        STORE.commit({
            "type": "token",
            "target": target,
            "identity": identity,
            "token": token,
            "day": day,
            "idem": {"caller": caller, "key": key, "entry": {
                "path": path, "body": canonical, "status": 200, "response": response}},
        })
        return 200, response

    def _post_plan(self, caller: str, path: str) -> tuple[int, object]:
        state = STORE.state
        body = self._read_json()
        check_keys(body, ("day", "slots"))
        day = check_day(body["day"])
        slots = body["slots"]
        key = self._idempotency_key()
        outcome, info = self._lookup_idem(caller, key, path, body)
        if outcome == "replay":
            return info
        if outcome == "reuse":
            return self._error_tuple(409, "idempotency_key_reuse", "idempotency key reused")
        canonical = info
        if day < state.accepted_day:
            return self._idem_refusal(caller, key, path, canonical, 409, "stale_time", "stale")
        if day in state.plans:
            return self._idem_refusal(caller, key, path, canonical, 409, "already_planned", "planned")
        plan = {"day": day, "slots": slots, "upgrades": []}
        response = {"plan": plan}
        STORE.commit({
            "type": "plan",
            "day": day,
            "slots": slots,
            "upgrades": [],
            "idem": {"caller": caller, "key": key, "entry": {
                "path": path, "body": canonical, "status": 201, "response": response}},
        })
        return 201, response

    def _get_exposures(self, team_id, query: dict) -> tuple[int, object]:
        state = STORE.state
        as_of_val, known_val = self._parse_as_of_known(query, state)
        effective_state = build_historical_state(state, as_of_val, known_val) if as_of_val is not None else state

        limit = 100
        if "limit" in query:
            limit = int(query["limit"][0])
        after = None
        if "after" in query:
            left, right = query["after"][0].split("/")
            after = (left, right)
        deployment_id = None
        if "deployment_id" in query:
            deployment_id = query["deployment_id"][0]
        rows = open_exposure_rows(effective_state, deployment_id=deployment_id, team_id=team_id)
        if after is not None:
            rows = [row for row in rows if (row[0], row[1]) > after]
        page = rows[:limit]
        return 200, {
            "exposures": [row[2] for row in page],
            "has_more": len(rows) > limit,
        }

    def _get_summary_for_state(self, state: State) -> tuple[int, object]:
        day = state.accepted_day
        rows = open_exposure_rows(state)
        risk = 0
        overdue = 0
        exploited_open = 0
        for dep_id, adv_id, row in rows:
            deployment = state.deployments[dep_id]
            advisory = state.advisories[adv_id]
            exploited_day = advisory.get("exploited_day")
            exploited = exploited_day is not None and exploited_day <= day
            weight = (
                deployment["criticality"]
                * advisory["severity"]
                * (10 if exploited else 1)
                * (5 if day > row["fix_by"] else 1)
            )
            if row.get("accepted_until") is not None and row["accepted_until"] >= day:
                weight = 0
            risk += weight
            if row["overdue"]:
                overdue += 1
            if row["exploited"]:
                exploited_open += 1
        return 200, {
            "day": day,
            "open_exposures": len(rows),
            "overdue": overdue,
            "exploited_open": exploited_open,
            "risk": risk,
        }


class Server(ThreadingHTTPServer):
    request_queue_size = 256
    daemon_threads = True
    allow_reuse_address = True


def main() -> None:
    global STORE
    port = int(os.environ.get("PORT", "8080"))
    data_dir = os.environ.get("DATA_DIR") or os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "data")
    STORE = Store(data_dir)
    server = Server(("0.0.0.0", port), Handler)
    print(f"exposure stage-1 listening on 0.0.0.0:{port}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
