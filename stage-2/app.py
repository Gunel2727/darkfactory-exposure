#!/usr/bin/env python3
"""Exposure Stage 2 service.

A standard-library-only HTTP service implementing the Exposure Stage 2 API:
the Stage 1 API plus ecosystems with per-ecosystem version orders, shared plan
slots, yanks, freezes, stage-1 export import, and the ops dashboard.
State lives in memory behind one lock and is made durable with an fsynced
append-only journal plus periodic snapshots, so every response that has been
sent stays true across a SIGKILL restart.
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

# ---------------------------------------------------------------------------
# Validation patterns and small pure helpers
# ---------------------------------------------------------------------------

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
    """An error response with an HTTP status and machine-readable code."""

    def __init__(self, status: int, code: str, message: str = ""):
        super().__init__(message or code)
        self.status = status
        self.code = code
        self.message = message or code


def fail_validation(message: str = "validation_failed") -> None:
    raise ApiError(422, "validation_failed", message)


def is_int(value) -> bool:
    return type(value) is int  # bool is not an integer here


def is_id(value) -> bool:
    return isinstance(value, str) and ID_RE.fullmatch(value) is not None


def is_package(value) -> bool:
    return isinstance(value, str) and PACKAGE_RE.fullmatch(value) is not None


def _is_number(text: str) -> bool:
    return re.fullmatch(_NUM, text) is not None


def _crane_weight(char: str) -> int:
    # Spec order: '~' < end-of-run (the 0 sentinel appended per run) < letters < '.' < '+'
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
    """Comparable key for a version in its ecosystem, or None if not a version."""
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


def pkg_key(ecosystem: str, package: str) -> str:
    return ecosystem + ":" + package


def split_pkg_key(key: str) -> tuple[str, str]:
    ecosystem, _, package = key.partition(":")
    return ecosystem, package


def in_ranges(ecosystem: str, version: str, ranges: list) -> bool:
    at = version_key(ecosystem, version)
    for rng in ranges:
        introduced = rng["introduced"]
        fixed = rng["fixed"]
        if introduced is not None and at < version_key(ecosystem, introduced):
            continue
        if fixed is not None and at >= version_key(ecosystem, fixed):
            continue
        return True
    return False


def fix_by_for(opened_day: int, severity: int) -> int:
    for floor, days in FIX_BANDS:
        if severity >= floor:
            return opened_day + days
    return opened_day + 180


def exposure_weight(criticality: int, severity: int, exploited_day, day: int,
                    fix_by: int) -> int:
    exploited = exploited_day is not None and exploited_day <= day
    late = day > fix_by
    return criticality * severity * (10 if exploited else 1) * (5 if late else 1)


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
    if not is_version(value, ecosystem):
        fail_validation("invalid version")
    return value


def ecosystem_of(data: dict) -> str:
    """The ecosystem named by an object, defaulting to plain."""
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


# ---------------------------------------------------------------------------
# State and events
# ---------------------------------------------------------------------------

def _canonical(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


class State:
    """All service state. Only `apply_event` mutates it after construction."""

    def __init__(self) -> None:
        self.lsn = 0
        self.accepted_day = 0
        self.caller_tokens: dict[str, str] = {}
        self.token_to_caller: dict[str, str] = {}
        self.tokens_history: list[str] = []
        self.token_history_set: set[str] = set()
        self.teams: set[str] = set()
        self.deployments: dict[str, dict] = {}
        self.releases: dict[str, list[str]] = {}
        self.release_sets: dict[str, set[str]] = {}
        self.releases_all: list[dict] = []
        self.advisories: dict[str, dict] = {}
        self.advisory_by_package: dict[str, list[str]] = {}
        self.scans_log: list[dict] = []
        self.changes_log: list[dict] = []
        self.tokens_log: list[dict] = []
        self.exposures: dict[str, dict[str, dict]] = {}
        self.exposure_log: list[dict] = []
        self.open_record_index: dict[tuple[str, str], int] = {}
        self.plans: dict[int, dict] = {}
        self.idempotency: dict[str, dict[str, dict]] = {}

    # -- serialization ------------------------------------------------------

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
            "exposure_log": self.exposure_log,
            "plans": {str(day): plan for day, plan in self.plans.items()},
            "idempotency": self.idempotency,
        }

    def load_dict(self, data: dict) -> None:
        self.accepted_day = data["accepted_day"]
        self.caller_tokens = data["caller_tokens"]
        self.tokens_history = data["tokens_history"]
        self.teams = set(data["teams"])
        self.deployments = data["deployments"]
        self.releases = data["releases"]
        self.releases_all = data["releases_all"]
        self.advisories = data["advisories"]
        self.scans_log = data["scans_log"]
        self.changes_log = data["changes_log"]
        self.tokens_log = data["tokens_log"]
        self.exposure_log = data.get("exposure_log", [])
        if "exposures" in data:
            self.exposures = data["exposures"]
        else:
            # Export/snapshot documents keep only the exposure log; the open
            # exposure map is derived from open records to avoid duplicating it.
            self.exposures = {}
            for record in self.exposure_log:
                if record.get("closed_day") is None:
                    self.exposures.setdefault(record["deployment_id"], {})[
                        record["advisory_id"]] = {
                        "package": record["package"],
                        "version": record["version"],
                        "opened_day": record["opened_day"],
                        "fix_by": record["fix_by"],
                    }
        self.plans = {int(day): plan for day, plan in data["plans"].items()}
        self.idempotency = data["idempotency"]
        self.rebuild_indexes()

    def rebuild_indexes(self) -> None:
        self.token_to_caller = {token: caller for caller, token in self.caller_tokens.items()}
        self.token_history_set = set(self.tokens_history)
        self.release_sets = {pkg: set(versions) for pkg, versions in self.releases.items()}
        by_package: dict[str, list[str]] = {}
        for advisory_id, advisory in self.advisories.items():
            by_package.setdefault(advisory["package"], []).append(advisory_id)
        self.advisory_by_package = by_package
        self.open_record_index = {}
        for index, record in enumerate(self.exposure_log):
            if record.get("closed_day") is None:
                self.open_record_index[(record["deployment_id"], record["advisory_id"])] = index

    # -- mutation -----------------------------------------------------------

    def _store_idem(self, idem: dict) -> None:
        caller_map = self.idempotency.setdefault(idem["caller"], {})
        caller_map[idem["key"]] = idem["entry"]

    def apply_event(self, event: dict) -> None:
        kind = event["type"]
        if kind == "replace":
            self.load_dict(event["state"])
            return
        if kind == "idem_only":
            self._store_idem(event["idem"])
            return
        if kind == "release":
            package, version, day = event["package"], event["version"], event["day"]
            self.releases.setdefault(package, []).append(version)
            self.release_sets.setdefault(package, set()).add(version)
            self.releases_all.append({"package": package, "version": version, "day": day})
            self.accepted_day = max(self.accepted_day, day)
            self._store_idem(event["idem"])
            return
        if kind == "advisory":
            advisory = event["advisory"]
            advisory_id = advisory["advisory_id"]
            self.advisories[advisory_id] = advisory
            self.advisory_by_package.setdefault(advisory["package"], []).append(advisory_id)
            for deployment_id, exposure in event["opens"].items():
                self.exposures.setdefault(deployment_id, {})[advisory_id] = exposure
                record = {
                    "deployment_id": deployment_id,
                    "advisory_id": advisory_id,
                    "package": exposure["package"],
                    "version": exposure["version"],
                    "opened_day": exposure["opened_day"],
                    "fix_by": exposure["fix_by"],
                    "closed_day": None,
                }
                self.open_record_index[(deployment_id, advisory_id)] = len(self.exposure_log)
                self.exposure_log.append(record)
            self.accepted_day = max(self.accepted_day, event["day"])
            self._store_idem(event["idem"])
            return
        if kind == "exploited":
            self.advisories[event["advisory_id"]]["exploited_day"] = event["day"]
            self.accepted_day = max(self.accepted_day, event["day"])
            self._store_idem(event["idem"])
            return
        if kind == "scan":
            deployment_id = event["deployment_id"]
            deployment = self.deployments[deployment_id]
            deployment["packages"] = event["packages_after"]
            deployment["last_scan_day"] = event["day"]
            exposures_after = event["exposures_after"]
            old_map = self.exposures.get(deployment_id, {})
            for adv_id in old_map:
                if adv_id not in exposures_after:
                    index = self.open_record_index.pop((deployment_id, adv_id), None)
                    if index is not None:
                        self.exposure_log[index]["closed_day"] = event["day"]
            for adv_id, exposure in exposures_after.items():
                if adv_id in old_map:
                    index = self.open_record_index.get((deployment_id, adv_id))
                    if index is not None:
                        self.exposure_log[index]["version"] = exposure["version"]
                else:
                    record = {
                        "deployment_id": deployment_id,
                        "advisory_id": adv_id,
                        "package": exposure["package"],
                        "version": exposure["version"],
                        "opened_day": exposure["opened_day"],
                        "fix_by": exposure["fix_by"],
                        "closed_day": None,
                    }
                    self.open_record_index[(deployment_id, adv_id)] = len(self.exposure_log)
                    self.exposure_log.append(record)
            if exposures_after:
                self.exposures[deployment_id] = exposures_after
            else:
                self.exposures.pop(deployment_id, None)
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
        raise ValueError(f"unknown event type {kind!r}")


# ---------------------------------------------------------------------------
# Durable store: fsynced append-only journal + snapshots
# ---------------------------------------------------------------------------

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
    """Holds the single State and makes each event durable before returning."""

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
                # Drop a torn trailing line so future appends start on a clean line.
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
        """Apply `event`, append it durably to the journal, then respond."""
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
        """Atomically store a full snapshot and clear journal entries it covers."""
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
# View helpers (read-only over State)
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
    }


def open_exposure_rows(state: State, deployment_id=None, team_id=None):
    """Sorted open exposure rows as (deployment_id, advisory_id, row)."""
    rows = []
    for dep_id, adv_map in state.exposures.items():
        if deployment_id is not None and dep_id != deployment_id:
            continue
        if team_id is not None:
            dep = state.deployments.get(dep_id)
            if dep is None or dep["team_id"] != team_id:
                continue
        for adv_id, exposure in adv_map.items():
            advisory = state.advisories[adv_id]
            due = exposure["fix_by"]
            rows.append((dep_id, adv_id, {
                "deployment_id": dep_id,
                "advisory_id": adv_id,
                "package": exposure["package"],
                "version": exposure["version"],
                "opened_day": exposure["opened_day"],
                "fix_by": due,
                "exploited": advisory["exploited_day"] is not None,
                "overdue": state.accepted_day > due,
            }))
    rows.sort(key=lambda item: (item[0], item[1]))
    return rows


# ---------------------------------------------------------------------------
# Planner
# ---------------------------------------------------------------------------

_MISSING = object()


def build_plan(state: State, day: int, slots: int) -> list[dict]:
    """Choose up to `slots` upgrades maximising closed open-exposure weight today.

    Obeys rules 3 and 4: only windowed deployments, only packages they run, only
    released versions newer than the running one, at most one upgrade per
    deployment and package; when no closing upgrade remains it stops.

    For each (deployment, package) the best target version is found with a
    containment sweep over the package's sorted releases instead of testing
    every version against every advisory, and identical exposure groups are
    evaluated once.
    """
    if slots <= 0:
        return []

    # Weight factors that depend only on the advisory, not the deployment.
    advisory_factor: dict[str, int] = {}
    for adv_id, advisory in state.advisories.items():
        exploited = advisory["exploited_day"] is not None and \
            advisory["exploited_day"] <= day
        advisory_factor[adv_id] = advisory["severity"] * (10 if exploited else 1)

    grouped: dict[tuple[str, str], list] = {}
    for dep_id, adv_map in state.exposures.items():
        deployment = state.deployments.get(dep_id)
        if deployment is None:
            continue
        if day % 7 not in deployment["windows"]:
            continue
        criticality = deployment["criticality"]
        for adv_id, exposure in adv_map.items():
            weight = criticality * advisory_factor[adv_id] * (
                5 if day > exposure["fix_by"] else 1)
            grouped.setdefault((dep_id, exposure["package"]), []).append(
                (adv_id, weight))

    version_cache: dict[str, tuple[list, list]] = {}
    span_cache: dict[str, tuple] = {}
    group_cache: dict[tuple, object] = {}

    def package_versions(package: str):
        cached = version_cache.get(package)
        if cached is None:
            entries = sorted((version_key("plain", version), version)
                             for version in state.releases.get(package, ()))
            cached = ([item[0] for item in entries], [item[1] for item in entries])
            version_cache[package] = cached
        return cached

    def advisory_spans(adv_id: str, version_tuples: list) -> tuple:
        cached = span_cache.get(adv_id)
        if cached is not None:
            return cached
        advisory = state.advisories[adv_id]
        count = len(version_tuples)
        spans = []
        for rng in advisory["ranges"]:
            introduced = rng["introduced"]
            fixed = rng["fixed"]
            lo = 0 if introduced is None else bisect_left(
                version_tuples, version_key("plain", introduced))
            hi = count if fixed is None else bisect_left(
                version_tuples, version_key("plain", fixed))
            if lo < hi:
                spans.append((lo, hi))
        if spans:
            spans.sort()
            merged = [spans[0]]
            for lo, hi in spans[1:]:
                last_lo, last_hi = merged[-1]
                if lo <= last_hi:
                    if hi > last_hi:
                        merged[-1] = (last_lo, hi)
                else:
                    merged.append((lo, hi))
            result = tuple(merged)
        else:
            result = ()
        span_cache[adv_id] = result
        return result

    def evaluate_group(package: str, running_tuple: tuple,
                       exposures: tuple):
        version_tuples, version_strings = package_versions(package)
        start = bisect_right(version_tuples, running_tuple)
        count = len(version_tuples)
        if start >= count:
            return None
        diff = [0] * (count + 1)
        total = 0
        for adv_id, weight in exposures:
            total += weight
            for lo, hi in advisory_spans(adv_id, version_tuples):
                diff[lo] += weight
                diff[hi] -= weight
        covered = sum(diff[:start]) if start else 0
        best_closed = 0
        best_idx = -1
        for index in range(start, count):
            covered += diff[index]
            closed = total - covered
            # Later (newer) versions win ties, matching the previous scan.
            if closed > 0 and closed >= best_closed:
                best_closed = closed
                best_idx = index
        if best_idx < 0:
            return None
        return best_closed, version_strings[best_idx]

    candidates = []
    for (dep_id, package), exposures in grouped.items():
        deployment = state.deployments[dep_id]
        running = deployment["packages"].get(package)
        if running is None:
            continue
        running_tuple = version_key("plain", running)
        signature = tuple(sorted(exposures))
        cache_key = (package, running_tuple, signature)
        result = group_cache.get(cache_key, _MISSING)
        if result is _MISSING:
            result = evaluate_group(package, running_tuple, signature)
            group_cache[cache_key] = result
        if result is not None:
            best_weight, best_version = result
            candidates.append((best_weight, dep_id, package, best_version))
    candidates.sort(key=lambda item: (-item[0], item[1], item[2]))
    upgrades = []
    for _, dep_id, package, version in candidates[:slots]:
        upgrades.append({
            "deployment_id": dep_id,
            "package": package,
            "version": version,
        })
    return upgrades


# ---------------------------------------------------------------------------
# HTTP layer
# ---------------------------------------------------------------------------

STORE: Store  # initialized in main()


class RawResponse:
    """A pre-serialized JSON response body."""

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
    """Validate a reset body (spec section 4) and return a state dict."""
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
        "exposures": {},
        "exposure_log": [],
        "plans": {},
        "idempotency": {},
    }


def validate_import_payload(payload) -> dict:
    """Strict shape check for an imported export payload."""
    if not isinstance(payload, dict):
        fail_validation("invalid import document")
    required = {
        "accepted_day", "caller_tokens", "tokens_history", "teams",
        "deployments", "releases", "releases_all", "advisories",
        "scans_log", "changes_log", "tokens_log",
        "exposure_log", "plans", "idempotency",
    }
    if set(payload.keys()) != required:
        fail_validation("invalid import document")
    if not is_int(payload["accepted_day"]) or payload["accepted_day"] < 0:
        fail_validation("invalid import document")
    dict_fields = ("caller_tokens", "deployments", "releases", "advisories",
                   "plans", "idempotency")
    list_fields = ("tokens_history", "teams", "releases_all", "scans_log",
                   "changes_log", "tokens_log", "exposure_log")
    for name in dict_fields:
        if not isinstance(payload[name], dict):
            fail_validation("invalid import document")
    for name in list_fields:
        if not isinstance(payload[name], list):
            fail_validation("invalid import document")
    try:
        for deployment_id, dep in payload["deployments"].items():
            if not isinstance(dep, dict):
                fail_validation("invalid import document")
            for key in ("deployment_id", "team_id", "criticality", "windows",
                        "packages", "last_scan_day"):
                if key not in dep:
                    fail_validation("invalid import document")
            if not isinstance(dep["packages"], dict) or not isinstance(dep["windows"], list):
                fail_validation("invalid import document")
        for advisory_id, adv in payload["advisories"].items():
            if not isinstance(adv, dict) or not isinstance(adv.get("ranges"), list):
                fail_validation("invalid import document")
            for key in ("advisory_id", "package", "ranges", "severity",
                        "likelihood", "published_day", "exploited_day"):
                if key not in adv:
                    fail_validation("invalid import document")
        for day_key, plan in payload["plans"].items():
            int(day_key)
            if not isinstance(plan, dict) or not isinstance(plan.get("upgrades"), list):
                fail_validation("invalid import document")
        for record in payload["exposure_log"]:
            if not isinstance(record, dict):
                fail_validation("invalid import document")
            for key in ("deployment_id", "advisory_id", "package", "version",
                        "opened_day", "fix_by", "closed_day"):
                if key not in record:
                    fail_validation("invalid import document")
        for caller, key_map in payload["idempotency"].items():
            if not isinstance(key_map, dict):
                fail_validation("invalid import document")
            for key, entry in key_map.items():
                if not isinstance(entry, dict):
                    fail_validation("invalid import document")
                for name in ("path", "body", "status", "response"):
                    if name not in entry:
                        fail_validation("invalid import document")
    except (ValueError, TypeError, AttributeError):
        fail_validation("invalid import document")
    return payload


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "ExposureStage1/1.0"
    sys_version = ""

    def log_message(self, *_args) -> None:
        pass

    # -- low-level response -------------------------------------------------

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

    def do_GET(self) -> None:  # noqa: N802
        self._dispatch("GET")

    def do_POST(self) -> None:  # noqa: N802
        self._dispatch("POST")

    def do_PUT(self) -> None:  # noqa: N802
        self._dispatch("PUT")

    def do_PATCH(self) -> None:  # noqa: N802
        self._dispatch("PATCH")

    def do_DELETE(self) -> None:  # noqa: N802
        self._dispatch("DELETE")

    def _dispatch(self, method: str) -> None:
        try:
            # Consume the request body up front so keep-alive connections stay
            # aligned even when an error is returned before body validation.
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
        except Exception:  # pylint: disable=broad-except
            traceback.print_exc()
            try:
                self._send_error(500, "internal_error", "internal error")
            except (BrokenPipeError, ConnectionResetError):
                pass

    # -- request helpers ----------------------------------------------------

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
        """Return ('replay', (status, body)) or ('reuse', None) or ('new', canonical)."""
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

    # -- routing ------------------------------------------------------------

    def _route(self, method: str, path: str, query: dict) -> tuple[int, object]:
        parts = [] if path == "/" else [urllib.parse.unquote(seg) for seg in path.split("/")[1:]]
        state = STORE.state

        # Public test endpoints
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
            if document["format"] != EXPORT_FORMAT:
                fail_validation("invalid import document")
            payload = validate_import_payload(document["payload"])
            checksum = hashlib.sha256(_payload_bytes(payload)).hexdigest()
            if not isinstance(document["checksum"], str) or \
                    document["checksum"] != checksum:
                fail_validation("invalid import document")
            STORE.commit({"type": "replace", "state": payload}, checkpoint=True)
            return 204, None

        # Routes below require authentication; permission precedes path ids.
        if method == "POST" and parts == ["releases"]:
            caller, _ = self._authenticate()
            self._require_role(caller, {"feed"})
            return self._post_release(caller, path)
        if method == "POST" and parts == ["advisories"]:
            caller, _ = self._authenticate()
            self._require_role(caller, {"feed"})
            return self._post_advisory(caller, path)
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
            deployment = state.deployments.get(deployment_id)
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
            return self._get_summary()
        raise ApiError(404, "not_found", "unknown route")

    # -- endpoint implementations ------------------------------------------

    def _post_release(self, caller: str, path: str) -> tuple[int, object]:
        state = STORE.state
        body = self._read_json()
        check_keys(body, ("package", "version", "day"), ("ecosystem",))
        package = check_package(body["package"])
        ecosystem = ecosystem_of(body)
        version = check_version(body["version"], ecosystem)
        day = check_day(body["day"])
        key = self._idempotency_key()
        outcome, info = self._lookup_idem(caller, key, path, body)
        if outcome == "replay":
            return info
        if outcome == "reuse":
            return self._error_tuple(409, "idempotency_key_reuse", "idempotency key reused")
        canonical = info
        if day < state.accepted_day:
            return self._idem_refusal(caller, key, path, canonical, 409, "stale_time",
                                      "day is lower than the highest accepted day")
        if version in state.release_sets.get(package, set()):
            return self._idem_refusal(caller, key, path, canonical, 409,
                                      "already_released", "version already released")
        response = {"release": {"package": package, "version": version, "day": day}}
        STORE.commit({
            "type": "release",
            "package": package,
            "version": version,
            "day": day,
            "idem": {"caller": caller, "key": key, "entry": {
                "path": path, "body": canonical, "status": 201, "response": response}},
        })
        return 201, response

    def _post_advisory(self, caller: str, path: str) -> tuple[int, object]:
        state = STORE.state
        body = self._read_json()
        check_keys(body, ("advisory_id", "package", "ranges", "severity",
                          "likelihood", "day"), ("ecosystem",))
        advisory_id = check_id(body["advisory_id"])
        package = check_package(body["package"])
        ecosystem = ecosystem_of(body)
        ranges_in = body["ranges"]
        if not isinstance(ranges_in, list) or not (1 <= len(ranges_in) <= 10):
            fail_validation("ranges must hold 1 to 10 ranges")
        ranges = []
        for rng in ranges_in:
            rng = require_object(rng)
            check_keys(rng, ("introduced", "fixed"))
            introduced = rng["introduced"]
            fixed = rng["fixed"]
            if introduced is not None:
                introduced = check_version(introduced, ecosystem)
            if fixed is not None:
                fixed = check_version(fixed, ecosystem)
            if introduced is not None and fixed is not None and version_key(ecosystem, introduced) >= version_key(ecosystem, fixed):
                fail_validation("introduced must be older than fixed")
            ranges.append({"introduced": introduced, "fixed": fixed})
        severity = body["severity"]
        if not is_int(severity) or severity < 0 or severity > 100:
            fail_validation("severity must be an integer from 0 to 100")
        likelihood = body["likelihood"]
        if not is_int(likelihood) or likelihood < 0 or likelihood > 1000:
            fail_validation("likelihood must be an integer from 0 to 1000")
        day = check_day(body["day"])
        key = self._idempotency_key()
        outcome, info = self._lookup_idem(caller, key, path, body)
        if outcome == "replay":
            return info
        if outcome == "reuse":
            return self._error_tuple(409, "idempotency_key_reuse", "idempotency key reused")
        canonical = info
        if day < state.accepted_day:
            return self._idem_refusal(caller, key, path, canonical, 409, "stale_time",
                                      "day is lower than the highest accepted day")
        if advisory_id in state.advisories:
            return self._idem_refusal(caller, key, path, canonical, 409,
                                      "already_exists", "advisory already exists")
        advisory = {
            "advisory_id": advisory_id,
            "ecosystem": ecosystem,
            "package": package,
            "ranges": ranges,
            "severity": severity,
            "likelihood": likelihood,
            "published_day": day,
            "exploited_day": None,
        }
        opens = {}
        due = fix_by_for(day, severity)
        for dep_id, deployment in state.deployments.items():
            running = deployment["packages"].get(package)
            if running is not None and in_ranges(ecosystem, running, ranges):
                opens[dep_id] = {
                    "package": package,
                    "version": running,
                    "opened_day": day,
                    "fix_by": due,
                }
        response = {"advisory": advisory_view(advisory)}
        STORE.commit({
            "type": "advisory",
            "advisory": advisory,
            "opens": opens,
            "day": day,
            "idem": {"caller": caller, "key": key, "entry": {
                "path": path, "body": canonical, "status": 201, "response": response}},
        })
        return 201, response

    def _post_exploited(self, caller: str, path: str, advisory_id: str) -> tuple[int, object]:
        state = STORE.state
        body = self._read_json()
        check_keys(body, ("day",))
        day = check_day(body["day"])
        key = self._idempotency_key()
        outcome, info = self._lookup_idem(caller, key, path, body)
        if outcome == "replay":
            return info
        if outcome == "reuse":
            return self._error_tuple(409, "idempotency_key_reuse", "idempotency key reused")
        canonical = info
        if day < state.accepted_day:
            return self._idem_refusal(caller, key, path, canonical, 409, "stale_time",
                                      "day is lower than the highest accepted day")
        if state.advisories[advisory_id]["exploited_day"] is not None:
            return self._idem_refusal(caller, key, path, canonical, 409,
                                      "already_exploited", "advisory already flagged")
        advisory = advisory_view(state.advisories[advisory_id])
        advisory["exploited_day"] = day
        response = {"advisory": advisory}
        STORE.commit({
            "type": "exploited",
            "advisory_id": advisory_id,
            "day": day,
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
            if package in packages:
                fail_validation("package listed twice")
            packages[package] = version
        key = self._idempotency_key()
        outcome, info = self._lookup_idem(caller, key, path, body)
        if outcome == "replay":
            return info
        if outcome == "reuse":
            return self._error_tuple(409, "idempotency_key_reuse", "idempotency key reused")
        canonical = info
        if day < state.accepted_day:
            return self._idem_refusal(caller, key, path, canonical, 409, "stale_time",
                                      "day is lower than the highest accepted day")
        for package, version in packages.items():
            if version not in state.release_sets.get(package, set()):
                return self._idem_refusal(caller, key, path, canonical, 409,
                                          "unknown_release", "package version is not released")
        packages_after = {pkg: packages[pkg] for pkg in sorted(packages)}
        old_exposures = state.exposures.get(deployment_id, {})
        holding = {}
        for package, version in packages_after.items():
            for advisory_id in state.advisory_by_package.get(package, ()):
                advisory = state.advisories[advisory_id]
                if in_ranges(advisory.get("ecosystem", "plain"), version, advisory["ranges"]):
                    holding[advisory_id] = (package, version, advisory)
        exposures_after = {}
        for advisory_id, (package, version, advisory) in holding.items():
            old = old_exposures.get(advisory_id)
            if old is not None:
                exposures_after[advisory_id] = {
                    "package": package,
                    "version": version,
                    "opened_day": old["opened_day"],
                    "fix_by": old["fix_by"],
                }
            else:
                exposures_after[advisory_id] = {
                    "package": package,
                    "version": version,
                    "opened_day": day,
                    "fix_by": fix_by_for(day, advisory["severity"]),
                }
        deployment = dict(state.deployments[deployment_id])
        deployment["packages"] = packages_after
        deployment["last_scan_day"] = day
        response = {"deployment": deployment_view(deployment)}
        STORE.commit({
            "type": "scan",
            "deployment_id": deployment_id,
            "day": day,
            "packages_after": packages_after,
            "exposures_after": exposures_after,
            "scan_record": {
                "deployment_id": deployment_id,
                "day": day,
                "packages": [{"package": pkg, "version": ver_}
                             for pkg, ver_ in packages_after.items()],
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
        if "criticality" not in body and "windows" not in body:
            fail_validation("at least one of criticality and windows is required")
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
            return self._idem_refusal(caller, key, path, canonical, 409, "stale_time",
                                      "day is lower than the highest accepted day")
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

    def _post_token(self, caller: str, path: str) -> tuple[int, object]:
        state = STORE.state
        body = self._read_json()
        has_role = "role" in body
        has_team = "team_id" in body
        if has_role == has_team:
            fail_validation("body must name exactly one of role or team_id")
        if has_role:
            check_keys(body, ("role", "token", "day"))
            role = body["role"]
            if not isinstance(role, str) or role not in ("feed", "scanner"):
                fail_validation("role must be feed or scanner")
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
            return self._idem_refusal(caller, key, path, canonical, 409, "stale_time",
                                      "day is lower than the highest accepted day")
        if has_team and identity_value not in state.teams:
            return self._idem_refusal(caller, key, path, canonical, 404,
                                      "not_found", "unknown team")
        if token in state.token_history_set:
            return self._idem_refusal(caller, key, path, canonical, 409,
                                      "token_taken", "token already held")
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
        if not is_int(slots) or slots < 0 or slots > 1000:
            fail_validation("slots must be an integer from 0 to 1000")
        key = self._idempotency_key()
        outcome, info = self._lookup_idem(caller, key, path, body)
        if outcome == "replay":
            return info
        if outcome == "reuse":
            return self._error_tuple(409, "idempotency_key_reuse", "idempotency key reused")
        canonical = info
        if day < state.accepted_day:
            return self._idem_refusal(caller, key, path, canonical, 409, "stale_time",
                                      "day is lower than the highest accepted day")
        if day in state.plans:
            return self._idem_refusal(caller, key, path, canonical, 409,
                                      "already_planned", "a plan already exists for this day")
        upgrades = build_plan(state, day, slots)
        plan = {"day": day, "slots": slots, "upgrades": upgrades}
        response = {"plan": plan}
        STORE.commit({
            "type": "plan",
            "day": day,
            "slots": slots,
            "upgrades": upgrades,
            "idem": {"caller": caller, "key": key, "entry": {
                "path": path, "body": canonical, "status": 201, "response": response}},
        })
        return 201, response

    def _get_exposures(self, team_id, query: dict) -> tuple[int, object]:
        state = STORE.state
        limit = 100
        if "limit" in query:
            raw = query["limit"][0]
            if DATE_RE.fullmatch(raw) is None:
                fail_validation("invalid limit")
            limit = int(raw)
            if limit < 1 or limit > 500:
                fail_validation("limit out of range")
        after = None
        if "after" in query:
            raw = query["after"][0]
            if raw.count("/") != 1:
                fail_validation("invalid after cursor")
            left, right = raw.split("/")
            if not is_id(left) or not is_id(right):
                fail_validation("invalid after cursor")
            after = (left, right)
        deployment_id = None
        if "deployment_id" in query:
            deployment_id = query["deployment_id"][0]
            deployment = state.deployments.get(deployment_id)
            if deployment is None or (team_id is not None and deployment["team_id"] != team_id):
                raise ApiError(404, "not_found", "unknown deployment")
        rows = open_exposure_rows(state, deployment_id=deployment_id, team_id=team_id)
        if after is not None:
            rows = [row for row in rows if (row[0], row[1]) > after]
        page = rows[:limit]
        return 200, {
            "exposures": [row[2] for row in page],
            "has_more": len(rows) > limit,
        }

    def _get_summary(self) -> tuple[int, object]:
        state = STORE.state
        day = state.accepted_day
        rows = open_exposure_rows(state)
        risk = 0
        overdue = 0
        exploited_open = 0
        for dep_id, adv_id, row in rows:
            deployment = state.deployments[dep_id]
            advisory = state.advisories[adv_id]
            risk += exposure_weight(
                deployment["criticality"], advisory["severity"],
                advisory["exploited_day"], day, row["fix_by"])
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
    global STORE  # pylint: disable=global-statement
    port = int(os.environ.get("PORT", "8080"))
    data_dir = os.environ.get("DATA_DIR") or os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "data")
    STORE = Store(data_dir)
    server = Server(("0.0.0.0", port), Handler)
    print(f"exposure stage-1 listening on 0.0.0.0:{port}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
