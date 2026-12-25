"""Target and port parsing helpers shared by stage modules."""

from __future__ import annotations

import ipaddress
import os
import re
from array import array
from bisect import bisect_left, bisect_right
from collections.abc import Callable, Iterable, Iterator, Sequence
from dataclasses import dataclass, field, replace
from functools import cached_property
from typing import Any, Literal
from urllib.parse import urlparse, urlunsplit

DEFAULT_MAX_NETWORK_HOSTS = 65_536
DEFAULT_STREAM_TARGET_WINDOW_SIZE = 4_096


def _clean_target_token(value: str) -> str:
    """Discard leading BOM/whitespace without changing characters inside a target."""
    start = 0
    while start < len(value) and (value[start].isspace() or value[start] == "\ufeff"):
        start += 1
    return value[start:].rstrip()


def _looks_like_target_file(candidate: str) -> bool:
    lowered = candidate.lower()
    if candidate.startswith((".", "/", "~")) or "\\" in candidate or "/" in candidate:
        return True
    return lowered.endswith((".txt", ".list", ".hosts", ".csv"))


def paths_refer_to_same_file(first: str, second: str) -> bool:
    first_path = os.path.normcase(os.path.realpath(os.path.abspath(os.path.expanduser(first))))
    second_path = os.path.normcase(os.path.realpath(os.path.abspath(os.path.expanduser(second))))
    if first_path == second_path:
        return True
    try:
        return os.path.samefile(first_path, second_path)
    except OSError:
        return False


def collect_target_input_files(targets: str | None) -> tuple[str, ...]:
    """Return existing target-list files referenced directly or recursively.

    Paths are expanded and resolved so callers can guard output destinations
    against relative paths, symlink aliases, and ``~/...`` inputs. The walk
    follows the same comma, comment, and nested-file rules as target parsing.
    """
    if not targets:
        return ()
    files: list[str] = []
    processed: set[str] = set()

    def consume(raw_token: str) -> None:
        item = _clean_target_token(str(raw_token or ""))
        if not item:
            return
        expanded_path = os.path.expanduser(item)
        if not _looks_like_target_file(item) or not os.path.isfile(expanded_path):
            return
        real = os.path.realpath(expanded_path)
        if real in processed:
            return
        processed.add(real)
        files.append(real)
        with open(real, encoding="utf-8") as stream:
            for raw_line in stream:
                clean = raw_line.split("#", 1)[0].strip()
                if clean:
                    for part in clean.split(","):
                        consume(part)

    for token in targets.split(","):
        consume(token)
    return tuple(files)


def normalize_scan_host(value: str) -> str | None:
    raw = _clean_target_token(value or "")
    if not raw:
        return None

    # B1 fix: `urlparse('//2001:db8::1').hostname` returns '2001' — the
    # library interprets the colon as a host/port boundary and silently
    # truncates the IPv6 literal. Detect unbracketed IPv6 first and hand
    # it to ipaddress so users get the real address instead of a hextet.
    if "://" not in raw and raw.count(":") >= 2 and not (raw.startswith("[") or "/" in raw):
        try:
            return str(ipaddress.IPv6Address(raw))
        except ValueError:
            pass

    parsed = urlparse(raw if "://" in raw else f"//{raw}", scheme="")
    host = parsed.hostname or raw
    host = host.strip()
    if ":" in host:
        try:
            host = str(ipaddress.IPv6Address(host))
        except ValueError:
            pass
    return host or None


def normalize_ip_literal(value: str) -> str | None:
    host = normalize_scan_host(value)
    if not host:
        return None
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return None
    return host


@dataclass(frozen=True)
class ScanTargetSpec:
    host: str
    scheme: str | None = None
    explicit_port: int | None = None
    raw: str | None = field(default=None, compare=False)
    path: str = ""
    query: str = ""
    fragment: str = ""
    source: str | None = field(default=None, compare=False)
    normalized_key: str | None = field(default=None, compare=False)
    # Internal lifecycle selector when an explicit HTTP endpoint exposes both
    # the management UI and the underlying service on one origin.
    surface_hint: str | None = field(default=None, compare=False)


@dataclass(frozen=True)
class ScanExecutionGroup:
    hosts: list[str]
    port: int
    scheme_hint: str | None = None
    target_specs: list[ScanTargetSpec] | None = field(default=None, compare=False)


@dataclass(frozen=True)
class TargetExclusions:
    """Host-level exclusions applied before scan work items are created."""

    hostnames: frozenset[str] = frozenset()
    ipv4_ranges: tuple[tuple[int, int], ...] = ()
    ipv6_networks: tuple[ipaddress.IPv6Network, ...] = ()

    def __bool__(self) -> bool:
        return bool(self.hostnames or self.ipv4_ranges or self.ipv6_networks)

    def matches(self, host: str) -> bool:
        value = str(host or "").strip()
        if not value:
            return False
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            return value.rstrip(".").lower() in self.hostnames
        if isinstance(address, ipaddress.IPv4Address):
            return _range_contains(self.ipv4_ranges, int(address))
        return any(address in network for network in self.ipv6_networks)


@dataclass(frozen=True)
class _ListTargetEntry:
    specs: tuple[ScanTargetSpec, ...] | list[ScanTargetSpec]

    @property
    def count(self) -> int:
        return len(self.specs)

    def iter_specs(self) -> Iterator[ScanTargetSpec]:
        yield from self.specs


_TARGET_LIST_BATCH_SIZE = 1024


@dataclass(frozen=True)
class _IPv4LiteralTargetEntry:
    """Compact consecutive bare IPv4 lines from one target file."""

    source_file: str
    addresses: array
    line_numbers: array

    @property
    def count(self) -> int:
        return len(self.addresses)

    def iter_specs(self) -> Iterator[ScanTargetSpec]:
        for address, line_number in zip(self.addresses, self.line_numbers, strict=True):
            host = str(ipaddress.IPv4Address(address))
            yield ScanTargetSpec(host=host, raw=host, source=f"{self.source_file}:{line_number}", normalized_key=host)


@dataclass(frozen=True)
class _IPv4RangeTargetEntry:
    ranges: tuple[tuple[int, int], ...]
    raw: str
    source: str | None

    @property
    def count(self) -> int:
        return sum(end - start + 1 for start, end in self.ranges)

    def iter_specs(self) -> Iterator[ScanTargetSpec]:
        for start, end in self.ranges:
            for value in range(start, end + 1):
                host = str(ipaddress.IPv4Address(value))
                yield ScanTargetSpec(
                    host=host,
                    scheme=None,
                    explicit_port=None,
                    raw=self.raw,
                    source=self.source,
                    normalized_key=host,
                )


@dataclass(frozen=True)
class StreamingTargetPlan:
    """A non-materialized target plan for command execution.

    The plan stores literal targets as small tuples, while large IPv4 CIDR
    inputs stay as integer ranges. Iterating the plan may generate millions of
    hosts, but constructing/counting it does not.
    """

    _entries: tuple[_ListTargetEntry | _IPv4LiteralTargetEntry | _IPv4RangeTargetEntry, ...]
    target_count: int
    no_port_count: int
    explicit_port_counts: dict[int, int] = field(default_factory=dict)
    bare_explicit_port_counts: dict[int, int] = field(default_factory=dict)
    explicit_ports: tuple[int, ...] = ()
    schemes: tuple[str, ...] = ()
    include_matrix_ports_for_bare_explicit_targets: bool = False
    bare_ipv4_hosts: set[int] = field(default_factory=set, compare=False, repr=False)
    _port_count_cache: dict[tuple[int, ...], int] = field(default_factory=dict, init=False, compare=False, repr=False)

    def __bool__(self) -> bool:
        return self.target_count > 0

    @property
    def has_explicit_port_targets(self) -> bool:
        return bool(self.explicit_port_counts)

    def iter_specs(self) -> Iterator[ScanTargetSpec]:
        for entry in self._entries:
            yield from entry.iter_specs()

    def iter_hosts(self) -> Iterator[str]:
        for entry in self._entries:
            if isinstance(entry, _IPv4LiteralTargetEntry):
                for address in entry.addresses:
                    yield str(ipaddress.IPv4Address(address))
            elif isinstance(entry, _IPv4RangeTargetEntry):
                for start, end in entry.ranges:
                    for address in range(start, end + 1):
                        yield str(ipaddress.IPv4Address(address))
            else:
                for spec in entry.specs:
                    yield spec.host

    def unique_host_count(self) -> int:
        """Count distinct hosts without expanding potentially large IPv4 ranges."""

        literal_hosts: set[str] = set()
        explicit_ipv4_hosts: set[int] = set()
        ranges: list[tuple[int, int]] = []
        for entry in self._entries:
            if isinstance(entry, _IPv4RangeTargetEntry):
                ranges.extend(entry.ranges)
            elif isinstance(entry, _IPv4LiteralTargetEntry):
                continue
            else:
                for spec in entry.specs:
                    try:
                        address = ipaddress.ip_address(spec.host)
                    except ValueError:
                        literal_hosts.add(spec.host)
                    else:
                        if isinstance(address, ipaddress.IPv4Address):
                            explicit_ipv4_hosts.add(int(address))
                        else:
                            literal_hosts.add(spec.host)
        merged: list[tuple[int, int]] = []
        for start, end in sorted(ranges):
            if merged and start <= merged[-1][1] + 1:
                merged[-1] = (merged[-1][0], max(merged[-1][1], end))
            else:
                merged.append((start, end))
        count = sum(end - start + 1 for start, end in merged) + len(literal_hosts)
        count += len(self.bare_ipv4_hosts)
        count += sum(address not in self.bare_ipv4_hosts for address in explicit_ipv4_hosts)
        count -= sum(_range_contains(merged, address) for address in self.bare_ipv4_hosts)
        count -= sum(
            address not in self.bare_ipv4_hosts and _range_contains(merged, address) for address in explicit_ipv4_hosts
        )
        return count

    def contains_host(self, host: str) -> bool:
        """Return whether a normalized host belongs to this lazy target plan."""

        value = str(host or "").strip()
        if not value:
            return False
        ipv4_value: int | None = None
        try:
            parsed_ip = ipaddress.ip_address(value)
            if isinstance(parsed_ip, ipaddress.IPv4Address):
                ipv4_value = int(parsed_ip)
        except ValueError:
            pass

        if ipv4_value is not None and ipv4_value in self.bare_ipv4_hosts:
            return True

        for entry in self._entries:
            if isinstance(entry, _IPv4RangeTargetEntry):
                if ipv4_value is not None and any(start <= ipv4_value <= end for start, end in entry.ranges):
                    return True
                continue
            if isinstance(entry, _IPv4LiteralTargetEntry):
                continue
            if any(spec.host == value for spec in entry.specs):
                return True
        return False

    def _spec_matches_port(
        self,
        spec: ScanTargetSpec,
        port: int,
        matrix_port_set: set[int],
    ) -> bool:
        port_int = int(port)
        if spec.explicit_port is None:
            return port_int in matrix_port_set
        if int(spec.explicit_port) == port_int:
            return True
        return (
            self.include_matrix_ports_for_bare_explicit_targets and spec.scheme is None and port_int in matrix_port_set
        )

    @cached_property
    def _explicit_specs_by_port(self) -> dict[int, tuple[ScanTargetSpec, ...]]:
        grouped: dict[int, list[ScanTargetSpec]] = {}
        for entry in self._entries:
            if isinstance(entry, _ListTargetEntry):
                for spec in entry.specs:
                    if spec.explicit_port is not None:
                        grouped.setdefault(int(spec.explicit_port), []).append(spec)
        return {port: tuple(specs) for port, specs in grouped.items()}

    def iter_specs_for_port(self, port: int, matrix_ports: tuple[int, ...]) -> Iterator[ScanTargetSpec]:
        """Yield specs whose effective port matches ``port``.

        Target-specific ports override the module matrix by default. When the
        command line explicitly supplied a port option, bare ``host:port``
        targets also inherit that matrix as additional ports. URL ports keep
        their existing override-only semantics.
        """
        matrix_port_set = {int(matrix_port) for matrix_port in matrix_ports}
        port_int = int(port)
        explicit_only = self.no_port_count == 0 and (
            not self.include_matrix_ports_for_bare_explicit_targets or not self.bare_explicit_port_counts
        )
        if port_int not in matrix_port_set or explicit_only:
            # With only explicit-port targets, the port index applies even to
            # matrix ports. Avoid scanning every URL in a large input file
            # once per module/exporter port while preserving per-port order.
            seen: set[str] = set()
            for spec in self._explicit_specs_by_port.get(port_int, ()):
                if spec.scheme is None:
                    if spec.host in seen:
                        continue
                    seen.add(spec.host)
                yield spec
            return
        literal_bare_hosts = {
            spec.host
            for entry in self._entries
            if isinstance(entry, _ListTargetEntry)
            for spec in entry.specs
            if spec.scheme is None and self._spec_matches_port(spec, port_int, matrix_port_set)
        }
        collision_hosts = {
            spec.host
            for entry in self._entries
            if isinstance(entry, _ListTargetEntry)
            for spec in entry.specs
            if spec.scheme is None
            and spec.explicit_port is not None
            and self._spec_matches_port(spec, port_int, matrix_port_set)
        }
        seen_bare_hosts: set[str] = set()
        for entry in self._entries:
            if isinstance(entry, _IPv4RangeTargetEntry):
                if port_int not in matrix_port_set:
                    continue
                for spec in entry.iter_specs():
                    if spec.host in literal_bare_hosts:
                        continue
                    yield spec
                continue

            for spec in entry.iter_specs():
                if not self._spec_matches_port(spec, port_int, matrix_port_set):
                    continue
                if spec.scheme is None and spec.host in collision_hosts:
                    if spec.host in seen_bare_hosts:
                        continue
                    seen_bare_hosts.add(spec.host)
                yield spec

    def iter_hosts_for_port(self, port: int, matrix_ports: tuple[int, ...]) -> Iterator[str]:
        for spec in self.iter_specs_for_port(port, matrix_ports):
            yield spec.host

    def first_spec(self) -> ScanTargetSpec | None:
        return next(self.iter_specs(), None)

    def single_spec(self) -> ScanTargetSpec | None:
        if self.target_count != 1:
            return None
        return self.first_spec()

    def execution_ports(self, default_ports: tuple[int, ...]) -> tuple[int, ...]:
        return tuple(dict.fromkeys((*default_ports, *self.explicit_ports)))

    def count_for_ports(self, default_ports: tuple[int, ...]) -> int:
        matrix_ports = tuple(dict.fromkeys(int(port) for port in default_ports))
        cached = self._port_count_cache.get(matrix_ports)
        if cached is None:
            result = self._count_for_ports(matrix_ports)
            # Plans are immutable; replacements own a fresh cache. Bound the
            # number of port matrices retained by embedded callers as well.
            if len(self._port_count_cache) >= 8:
                self._port_count_cache.clear()
            self._port_count_cache[matrix_ports] = result
            return result
        return cached

    def _count_for_ports(self, matrix_ports: tuple[int, ...]) -> int:
        total = self.no_port_count * len(matrix_ports)
        for count in self.explicit_port_counts.values():
            total += count
        if not self.explicit_port_counts:
            return total
        if self.include_matrix_ports_for_bare_explicit_targets:
            for target_port, count in self.bare_explicit_port_counts.items():
                total += count * sum(1 for port in matrix_ports if port != target_port)

        # The parser intentionally keeps distinct source pairs such as
        # ``host:8001`` and ``host:50051``. An additive CLI port can make both
        # resolve to the same effective host:port, which must execute once.
        # Correct the O(1) baseline using only materialized literal targets;
        # large CIDR ranges remain represented as intervals.
        ipv4_ranges = sorted(
            target_range
            for entry in self._entries
            if isinstance(entry, _IPv4RangeTargetEntry)
            for target_range in entry.ranges
        )
        bare_no_port_hosts: set[str] = set()
        bare_explicit_ports_by_host: dict[str, set[int]] = {}
        for entry in self._entries:
            if not isinstance(entry, _ListTargetEntry):
                continue
            for spec in entry.specs:
                if spec.scheme is not None:
                    continue
                if spec.explicit_port is None:
                    bare_no_port_hosts.add(spec.host)
                else:
                    bare_explicit_ports_by_host.setdefault(spec.host, set()).add(int(spec.explicit_port))

        def _host_has_matrix_target(host: str) -> bool:
            if host in bare_no_port_hosts:
                return True
            try:
                ip_value = ipaddress.ip_address(host)
            except ValueError:
                return False
            return isinstance(ip_value, ipaddress.IPv4Address) and (
                int(ip_value) in self.bare_ipv4_hosts or _range_contains(ipv4_ranges, int(ip_value))
            )

        matrix_port_set = set(matrix_ports)
        for host, target_ports in bare_explicit_ports_by_host.items():
            has_matrix_target = _host_has_matrix_target(host)
            if self.include_matrix_ports_for_bare_explicit_targets:
                occurrences_per_matrix_port = len(target_ports) + int(has_matrix_target)
                total -= max(0, occurrences_per_matrix_port - 1) * len(matrix_ports)
            elif has_matrix_target:
                total -= len(target_ports & matrix_port_set)
        return total

    def with_additional_ports_for_bare_explicit_targets(
        self,
        enabled: bool = True,
    ) -> StreamingTargetPlan:
        """Apply the run's explicit CLI port matrix to bare ``host:port`` targets."""

        enabled_bool = bool(enabled)
        if enabled_bool == self.include_matrix_ports_for_bare_explicit_targets:
            return self
        return replace(self, include_matrix_ports_for_bare_explicit_targets=enabled_bool)

    def hosts_sample(self, limit: int) -> list[str]:
        result: list[str] = []
        for host in self.iter_hosts():
            result.append(host)
            if len(result) >= limit:
                break
        return result

    def has_scheme(self, scheme: str) -> bool:
        return str(scheme or "").strip().lower() in self.schemes

    def with_scheme_default_ports(self, defaults: dict[str, int]) -> StreamingTargetPlan:
        """Return a plan where URL targets without ports receive scheme defaults.

        Bare hosts and CIDR ranges remain matrix-driven. Explicit URL/host ports
        always retain priority.
        """

        normalized_defaults: dict[str, int] = {}
        for raw_scheme, raw_port in defaults.items():
            scheme = str(raw_scheme or "").strip().lower()
            port = int(raw_port)
            if not scheme:
                continue
            if port < 1 or port > 65535:
                raise ValueError(f"default port for {scheme} must be within 1..65535")
            normalized_defaults[scheme] = port
        if not normalized_defaults:
            return self

        entries: list[_ListTargetEntry | _IPv4LiteralTargetEntry | _IPv4RangeTargetEntry] = []
        seen_specs: set[str] = set()
        target_count = 0
        no_port_count = 0
        explicit_port_counts: dict[int, int] = {}
        bare_explicit_port_counts: dict[int, int] = {}
        explicit_ports: list[int] = []
        schemes: list[str] = []

        for entry in self._entries:
            if isinstance(entry, (_IPv4RangeTargetEntry, _IPv4LiteralTargetEntry)):
                entries.append(entry)
                target_count += entry.count
                no_port_count += entry.count
                continue

            mapped_specs: list[ScanTargetSpec] = []
            for spec in entry.specs:
                mapped = spec
                scheme = str(spec.scheme or "").strip().lower()
                if spec.explicit_port is None and scheme in normalized_defaults:
                    mapped_port = normalized_defaults[scheme]
                    mapped = replace(
                        spec,
                        explicit_port=mapped_port,
                        normalized_key=_make_normalized_key(
                            host=spec.host,
                            scheme=spec.scheme,
                            port=mapped_port,
                            path=spec.path,
                            query=spec.query,
                            fragment=spec.fragment,
                        ),
                    )

                key = mapped.normalized_key or _make_normalized_key(
                    host=mapped.host,
                    scheme=mapped.scheme,
                    port=mapped.explicit_port,
                    path=mapped.path,
                    query=mapped.query,
                    fragment=mapped.fragment,
                )
                if key in seen_specs:
                    continue
                seen_specs.add(key)
                mapped_specs.append(mapped)
                target_count += 1

                if mapped.explicit_port is None:
                    no_port_count += 1
                else:
                    port = int(mapped.explicit_port)
                    if port not in explicit_port_counts:
                        explicit_ports.append(port)
                    explicit_port_counts[port] = explicit_port_counts.get(port, 0) + 1
                    if mapped.scheme is None:
                        bare_explicit_port_counts[port] = bare_explicit_port_counts.get(port, 0) + 1
                if scheme and scheme not in schemes:
                    schemes.append(scheme)

            if mapped_specs:
                entries.append(_ListTargetEntry(tuple(mapped_specs)))

        return StreamingTargetPlan(
            _entries=tuple(entries),
            target_count=target_count,
            no_port_count=no_port_count,
            explicit_port_counts=explicit_port_counts,
            bare_explicit_port_counts=bare_explicit_port_counts,
            explicit_ports=tuple(explicit_ports),
            schemes=tuple(schemes),
            include_matrix_ports_for_bare_explicit_targets=(self.include_matrix_ports_for_bare_explicit_targets),
            bare_ipv4_hosts=self.bare_ipv4_hosts,
        )


TargetUrlMode = Literal["preserve", "strip", "reject"]
TargetPathPolicy = Literal["preserve", "strip", "reject"]


@dataclass(frozen=True)
class TargetParsePolicy:
    """Canonical target parsing policy.

    `preserve` keeps URL scheme/explicit port for HTTP/API modules.
    `strip` accepts URLs but returns host-only specs for plain TCP modules.
    `reject` is useful for commands that must fail hard on URL targets.
    """

    max_network_hosts: int = DEFAULT_MAX_NETWORK_HOSTS
    url_mode: TargetUrlMode = "preserve"
    path_policy: TargetPathPolicy = "preserve"
    allowed_schemes: tuple[str, ...] = ("http", "https")
    source: str | None = None


def _make_normalized_key(
    *,
    host: str,
    scheme: str | None,
    port: int | None,
    path: str = "",
    query: str = "",
    fragment: str = "",
) -> str:
    if scheme:
        # urlsplit() removes brackets from an IPv6 hostname. Add them back
        # before building a URL key, otherwise ``host:port`` is ambiguous and
        # distinct IPv6 targets can collapse during de-duplication.
        netloc = f"[{host}]" if ":" in host and not host.startswith("[") else host
        if port is not None:
            netloc = f"{host}:{int(port)}"
            if ":" in host and not host.startswith("["):
                netloc = f"[{host}]:{int(port)}"
        # URL fragments never reach the server; an absent root and '/' have
        # identical HTTP request targets. Keep meaningful paths and queries.
        return urlunsplit((scheme, netloc, "" if path == "/" else path or "", query or "", ""))
    if port is not None:
        bare_host = f"[{host}]" if ":" in host and not host.startswith("[") else host
        return f"{bare_host}:{int(port)}"
    return host


def _parse_bare_target_authority(item: str, *, source: str | None = None) -> tuple[str, int | None]:
    """Parse ``host[:port]`` without confusing an unbracketed IPv6 literal.

    IPv6 ports are deliberately accepted only in the unambiguous
    ``[address]:port`` form. This helper is shared by eager and streaming
    target parsing through ``_consume_target_tokens``.
    """

    def _error(reason: str) -> ValueError:
        location = f" at {source}" if source else ""
        return ValueError(f"invalid target '{item}'{location}: {reason}")

    def _parse_port(raw_port: str) -> int:
        if not raw_port:
            raise _error("missing port")
        if not raw_port.isdecimal():
            raise _error(f"port '{raw_port}' must be an integer")
        port = int(raw_port)
        if port < 1 or port > 65535:
            raise _error(f"port '{raw_port}' must be within 1..65535")
        return port

    if item.startswith("[") or "]" in item:
        if not item.startswith("["):
            raise _error("malformed bracketed IPv6 address")
        closing = item.find("]")
        if closing < 0:
            raise _error("missing closing ']' in IPv6 address")
        raw_host = item[1:closing]
        suffix = item[closing + 1 :]
        if not raw_host:
            raise _error("missing IPv6 address")
        try:
            host = str(ipaddress.IPv6Address(raw_host))
        except ValueError as exc:
            raise _error(f"invalid IPv6 address '{raw_host}'") from exc
        if not suffix:
            return host, None
        if not suffix.startswith(":"):
            raise _error("unexpected text after bracketed IPv6 address")
        return host, _parse_port(suffix[1:])

    colon_count = item.count(":")
    if colon_count >= 2:
        try:
            return str(ipaddress.IPv6Address(item)), None
        except ValueError as exc:
            raise _error("invalid IPv6 address; use '[address]:port' when specifying a port") from exc

    if colon_count == 1:
        raw_host, raw_port = item.rsplit(":", 1)
        host = normalize_scan_host(raw_host) or ""
        if not host:
            raise _error("missing host")
        return host, _parse_port(raw_port)

    host = normalize_scan_host(item) or ""
    if not host:
        raise _error("missing host")
    return host, None


def _parse_ipv4_range(item: str, *, source: str | None = None) -> tuple[int, int] | None:
    # Only numeric, address-shaped tokens are ranges; DNS names with hyphens
    # (including names starting with an IP) retain their existing meaning.
    if "-" not in item or "." not in item or re.fullmatch(r"[0-9.\s:\-]+", item) is None:
        return None
    location = f" at {source}" if source else ""
    try:
        left, right = item.split("-")
        start, end = int(ipaddress.IPv4Address(left.strip())), int(ipaddress.IPv4Address(right.strip()))
        if start > end:
            raise ValueError("start address must not exceed end address")
    except ValueError as exc:
        raise ValueError(f"invalid IPv4 range '{item}'{location}: {exc}; use start_IP-end_IP") from exc
    return start, end


def _expand_network_targets(token: str, max_hosts: int) -> list[str]:
    network = ipaddress.ip_network(token, strict=False)

    if network.version == 4:
        estimated = int(network.num_addresses if network.prefixlen >= 31 else network.num_addresses - 2)
    else:
        estimated = int(network.num_addresses if network.prefixlen >= 127 else network.num_addresses)

    if estimated > max_hosts:
        raise ValueError(f"target network '{token}' expands to {estimated} hosts (limit: {max_hosts})")

    hosts = [str(addr) for addr in network.hosts()]
    if not hosts:
        hosts = [str(network.network_address)]
    return hosts


def _network_host_count(network: ipaddress._BaseNetwork) -> int:
    if network.version == 4:
        return int(network.num_addresses if network.prefixlen >= 31 else max(0, network.num_addresses - 2))
    return int(network.num_addresses if network.prefixlen >= 127 else network.num_addresses)


def _ipv4_network_host_range(network: ipaddress.IPv4Network) -> tuple[int, int] | None:
    start = int(network.network_address)
    end = int(network.broadcast_address)
    if network.prefixlen < 31:
        start += 1
        end -= 1
    if start > end:
        return None
    return start, end


def _subtract_ranges(base: tuple[int, int], excluded: list[tuple[int, int]]) -> list[tuple[int, int]]:
    segments = [base]
    for ex_start, ex_end in excluded:
        next_segments: list[tuple[int, int]] = []
        for start, end in segments:
            if ex_end < start or ex_start > end:
                next_segments.append((start, end))
                continue
            if ex_start > start:
                next_segments.append((start, ex_start - 1))
            if ex_end < end:
                next_segments.append((ex_end + 1, end))
        segments = next_segments
        if not segments:
            break
    return segments


def _merge_ipv4_range(ranges: list[tuple[int, int]], new_range: tuple[int, int]) -> list[tuple[int, int]]:
    """Insert into sorted disjoint ranges without re-sorting every prior IP."""
    start, end = new_range
    index = bisect_left(ranges, (start, -1))
    if index and ranges[index - 1][1] + 1 >= start:
        index -= 1
        start = ranges[index][0]
        end = max(end, ranges[index][1])
    stop = index
    while stop < len(ranges) and ranges[stop][0] <= end + 1:
        end = max(end, ranges[stop][1])
        stop += 1
    ranges[index:stop] = [(start, end)]
    return ranges


def _range_contains(ranges: Sequence[tuple[int, int]], value: int) -> bool:
    index = bisect_right(ranges, (value, 1 << 32)) - 1
    return index >= 0 and ranges[index][1] >= value


def parse_target_exclusions(values: str | Iterable[str] | None) -> TargetExclusions:
    """Parse comma-separated host, IP, IPv4 range, CIDR, URL-host, and file exclusions.

    Matching is host-level: ports, URL schemes, paths, and queries do not
    affect exclusion. DNS names are compared case-insensitively without a
    trailing dot. Files use the same comma/newline/comment syntax as targets
    and may include other existing files.
    """

    if values is None:
        return TargetExclusions()
    raw_values = (values,) if isinstance(values, str) else tuple(str(item) for item in values)
    hostnames: set[str] = set()
    ipv4_ranges: list[tuple[int, int]] = []
    ipv6_networks: list[ipaddress.IPv6Network] = []
    processed_files: set[str] = set()

    def _remember_host(host: str) -> None:
        value = str(host or "").strip()
        if not value:
            raise ValueError("empty --out-target entry")
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            hostnames.add(value.rstrip(".").lower())
            return
        if isinstance(address, ipaddress.IPv4Address):
            merged = _merge_ipv4_range(ipv4_ranges, (int(address), int(address)))
            ipv4_ranges[:] = merged
        else:
            ipv6_networks.append(ipaddress.IPv6Network(f"{address}/128"))

    def _consume(raw_token: str, *, source: str | None = None) -> None:
        item = _clean_target_token(str(raw_token or ""))
        if not item:
            return
        expanded_path = os.path.expanduser(item)
        if os.path.isfile(expanded_path):
            real = os.path.realpath(expanded_path)
            if real in processed_files:
                return
            processed_files.add(real)
            with open(real, encoding="utf-8") as fh:
                for line_no, raw_line in enumerate(fh, start=1):
                    clean = raw_line.split("#", 1)[0].strip()
                    if not clean:
                        continue
                    for part in clean.split(","):
                        _consume(part, source=f"{real}:{line_no}")
            return
        if "://" in item:
            parsed = urlparse(item)
            if not parsed.hostname:
                location = f" at {source}" if source else ""
                raise ValueError(f"invalid --out-target URL '{item}'{location}: missing host")
            _remember_host(parsed.hostname)
            return
        if "/" in item:
            try:
                network = ipaddress.ip_network(item, strict=False)
            except ValueError as exc:
                location = f" at {source}" if source else ""
                raise ValueError(f"invalid --out-target network or file '{item}'{location}: {exc}") from exc
            if isinstance(network, ipaddress.IPv4Network):
                merged = _merge_ipv4_range(
                    ipv4_ranges,
                    (int(network.network_address), int(network.broadcast_address)),
                )
                ipv4_ranges[:] = merged
            else:
                ipv6_networks.append(network)
            return
        address_range = _parse_ipv4_range(item, source=source)
        if address_range is not None:
            ipv4_ranges[:] = _merge_ipv4_range(ipv4_ranges, address_range)
            return
        try:
            host, _port = _parse_bare_target_authority(item, source=source)
        except ValueError as exc:
            raise ValueError(f"invalid --out-target entry '{item}': {exc}") from exc
        _remember_host(host)

    for raw_value in raw_values:
        for token in raw_value.split(","):
            _consume(token)

    unique_ipv6 = tuple(dict.fromkeys(ipv6_networks))
    return TargetExclusions(
        hostnames=frozenset(hostnames),
        ipv4_ranges=tuple(ipv4_ranges),
        ipv6_networks=unique_ipv6,
    )


def _consume_target_tokens(
    targets: str,
    *,
    policy: TargetParsePolicy,
    processed_files: set[str],
    append_spec: Callable[[ScanTargetSpec], None],
    handle_network: Callable[[str, str | None], None],
    handle_ipv4_range: Callable[[str, tuple[int, int], str | None], None],
) -> None:
    """Walk comma/file/URL/CIDR/IPv4-range tokens, delegating the strategy-specific
    parts to callbacks.

    `append_spec` receives each resolved single-host spec (bare host or URL).
    `handle_network` receives each ``host/prefix`` token (and its source) so the
    caller can either materialize hosts or keep them as ranges.
    `handle_ipv4_range` receives inclusive start/end addresses as integers. File inclusion,
    URL parsing/validation, and bare-host normalization are shared here so the
    streaming and eager parsers cannot drift apart.
    """

    def _consume_token(token: str, *, source: str | None = None) -> None:
        item = _clean_target_token(token)
        if not item:
            return

        expanded_path = os.path.expanduser(item)
        if _looks_like_target_file(item) and os.path.isfile(expanded_path):
            real = os.path.realpath(expanded_path)
            if real in processed_files:
                return
            processed_files.add(real)
            with open(real, encoding="utf-8") as fh:
                for line_no, raw in enumerate(fh, start=1):
                    clean = raw.split("#", 1)[0].strip()
                    if not clean:
                        continue
                    for part in clean.split(","):
                        _consume_token(part, source=f"{real}:{line_no}")
            return

        if "://" in item:
            parsed = urlparse(item)
            scheme = str(parsed.scheme or "").strip().lower()
            if scheme not in policy.allowed_schemes:
                raise ValueError(
                    f"unsupported target URL scheme '{scheme or '-'}' in '{item}' "
                    f"(supported: {', '.join(policy.allowed_schemes)})"
                )
            if policy.url_mode == "reject":
                raise ValueError(f"URL targets are not supported here: '{item}'")
            host = (parsed.hostname or "").strip()
            if ":" in host:
                try:
                    host = str(ipaddress.IPv6Address(host))
                except ValueError:
                    pass
            if not host:
                raise ValueError(f"invalid URL target '{item}': missing host")
            try:
                explicit_port = parsed.port
            except ValueError as exc:
                raise ValueError(f"invalid URL target '{item}': {exc}") from exc
            if policy.url_mode == "strip":
                append_spec(
                    ScanTargetSpec(
                        host=host,
                        scheme=None,
                        explicit_port=None,
                        raw=item,
                        source=source or policy.source,
                        normalized_key=host,
                    )
                )
            else:
                path = parsed.path or ""
                query = parsed.query or ""
                fragment = parsed.fragment or ""
                if policy.path_policy == "reject" and (path not in {"", "/"} or query or fragment):
                    raise ValueError(f"URL path/query are not supported here: '{item}'")
                if policy.path_policy == "strip":
                    path = ""
                    query = ""
                    fragment = ""
                normalized_key = _make_normalized_key(
                    host=host,
                    scheme=scheme,
                    port=explicit_port,
                    path=path,
                    query=query,
                    fragment=fragment,
                )
                append_spec(
                    ScanTargetSpec(
                        host=host,
                        scheme=scheme,
                        explicit_port=explicit_port,
                        raw=item,
                        path=path,
                        query=query,
                        fragment=fragment,
                        source=source or policy.source,
                        normalized_key=normalized_key,
                    )
                )
            return

        if "/" in item:
            handle_network(item, source)
            return

        address_range = _parse_ipv4_range(item, source=source or policy.source)
        if address_range is not None:
            handle_ipv4_range(item, address_range, source)
            return

        host, explicit_port = _parse_bare_target_authority(item, source=source or policy.source)
        append_spec(
            ScanTargetSpec(
                host=host,
                scheme=None,
                explicit_port=explicit_port,
                raw=item,
                source=source or policy.source,
                normalized_key=_make_normalized_key(
                    host=host,
                    scheme=None,
                    port=explicit_port,
                ),
            )
        )

    for token in targets.split(","):
        _consume_token(token)


def stream_scan_target_specs(
    targets: str | None,
    *,
    policy: TargetParsePolicy | None = None,
    exclude_targets: str | Iterable[str] | None = None,
) -> StreamingTargetPlan:
    """Parse targets into a lazy plan.

    IPv4 CIDR and explicit range targets are not bounded by `max_network_hosts` here. They are
    represented by ranges and generated on demand. IPv6 CIDR expansion remains
    bounded because its address space is too large to represent safely in the
    current execution model.
    """

    active_policy = policy or TargetParsePolicy()
    exclusions = parse_target_exclusions(exclude_targets)
    entries: list[_ListTargetEntry | _IPv4LiteralTargetEntry | _IPv4RangeTargetEntry] = []
    seen_specs: set[str] = set()
    seen_ipv4_ranges: list[tuple[int, int]] = []
    seen_bare_ipv4: set[int] = set()
    processed_files: set[str] = set()
    target_count = 0
    no_port_count = 0
    explicit_port_counts: dict[int, int] = {}
    bare_explicit_port_counts: dict[int, int] = {}
    explicit_ports: list[int] = []
    schemes: list[str] = []

    def _remember_count(spec: ScanTargetSpec, count: int = 1) -> None:
        nonlocal no_port_count
        if spec.explicit_port is None:
            no_port_count += count
        else:
            port = int(spec.explicit_port)
            if port not in explicit_port_counts:
                explicit_ports.append(port)
            explicit_port_counts[port] = explicit_port_counts.get(port, 0) + count
            if spec.scheme is None:
                bare_explicit_port_counts[port] = bare_explicit_port_counts.get(port, 0) + count
        if spec.scheme:
            scheme = str(spec.scheme).lower()
            if scheme not in schemes:
                schemes.append(scheme)

    def _append_list_spec(spec: ScanTargetSpec) -> None:
        nonlocal target_count, seen_ipv4_ranges
        if exclusions.matches(spec.host):
            return
        key = spec.normalized_key or _make_normalized_key(
            host=spec.host,
            scheme=spec.scheme,
            port=spec.explicit_port,
            path=spec.path,
            query=spec.query,
            fragment=spec.fragment,
        )
        bare_ipv4: int | None = None
        if spec.scheme is None and spec.explicit_port is None:
            try:
                ip_value = ipaddress.ip_address(spec.host)
            except ValueError:
                ip_value = None
            if isinstance(ip_value, ipaddress.IPv4Address):
                bare_ipv4 = int(ip_value)
                if bare_ipv4 in seen_bare_ipv4 or _range_contains(seen_ipv4_ranges, bare_ipv4):
                    return
                seen_bare_ipv4.add(bare_ipv4)
        if bare_ipv4 is None:
            if key in seen_specs:
                return
            seen_specs.add(key)
        source_file, separator, line_text = (spec.source or "").rpartition(":")
        if bare_ipv4 is not None and separator and line_text.isdecimal() and int(line_text) <= 0xFFFFFFFF:
            line_number = int(line_text)
            if entries and isinstance(entries[-1], _IPv4LiteralTargetEntry) and entries[-1].source_file == source_file:
                entries[-1].addresses.append(bare_ipv4)
                entries[-1].line_numbers.append(line_number)
            else:
                entries.append(
                    _IPv4LiteralTargetEntry(source_file, array("I", (bare_ipv4,)), array("I", (line_number,)))
                )
        else:
            previous = entries[-1] if entries else None
            batch = previous.specs if isinstance(previous, _ListTargetEntry) else None
            if isinstance(batch, list) and len(batch) < _TARGET_LIST_BATCH_SIZE:
                batch.append(spec)
            else:
                entries.append(_ListTargetEntry([spec]))
        target_count += 1
        _remember_count(spec)

    def _append_ipv4_range(item: str, host_range: tuple[int, int], source: str | None) -> None:
        nonlocal target_count, no_port_count, seen_ipv4_ranges
        remaining = _subtract_ranges(host_range, seen_ipv4_ranges)
        seen_ipv4_ranges = _merge_ipv4_range(seen_ipv4_ranges, host_range)
        if exclusions.ipv4_ranges:
            remaining = [
                segment
                for base_segment in remaining
                for segment in _subtract_ranges(base_segment, list(exclusions.ipv4_ranges))
            ]
        if remaining and seen_bare_ipv4:
            already_seen = sorted(value for value in seen_bare_ipv4 if host_range[0] <= value <= host_range[1])
            if already_seen:
                uncovered: list[tuple[int, int]] = []
                for start, end in remaining:
                    cursor = start
                    for value in already_seen:
                        if value < cursor:
                            continue
                        if value > end:
                            break
                        if cursor < value:
                            uncovered.append((cursor, value - 1))
                        cursor = value + 1
                    if cursor <= end:
                        uncovered.append((cursor, end))
                remaining = uncovered
        if not remaining:
            return
        entry = _IPv4RangeTargetEntry(tuple(remaining), item, source or active_policy.source)
        entries.append(entry)
        target_count += entry.count
        no_port_count += entry.count

    def _append_ipv6_network(item: str, network: ipaddress.IPv6Network, source: str | None) -> None:
        estimated = _network_host_count(network)
        if estimated > active_policy.max_network_hosts:
            raise ValueError(
                f"invalid network target '{item}': target network '{item}' expands to {estimated} hosts "
                f"(limit: {active_policy.max_network_hosts})"
            )
        for host in _expand_network_targets(item, active_policy.max_network_hosts):
            _append_list_spec(
                ScanTargetSpec(
                    host=host,
                    scheme=None,
                    explicit_port=None,
                    raw=item,
                    source=source or active_policy.source,
                    normalized_key=host,
                )
            )

    def _handle_network(item: str, source: str | None) -> None:
        try:
            network = ipaddress.ip_network(item, strict=False)
        except ValueError as exc:
            raise ValueError(f"invalid network target '{item}': {exc}") from exc
        if isinstance(network, ipaddress.IPv4Network):
            host_range = _ipv4_network_host_range(network)
            if host_range is not None:
                _append_ipv4_range(item, host_range, source)
        else:
            _append_ipv6_network(item, network, source)

    if targets:
        _consume_target_tokens(
            targets,
            policy=active_policy,
            processed_files=processed_files,
            append_spec=_append_list_spec,
            handle_network=_handle_network,
            handle_ipv4_range=_append_ipv4_range,
        )

    return StreamingTargetPlan(
        _entries=tuple(
            _ListTargetEntry(tuple(entry.specs)) if isinstance(entry, _ListTargetEntry) else entry for entry in entries
        ),
        target_count=target_count,
        no_port_count=no_port_count,
        explicit_port_counts=dict(explicit_port_counts),
        bare_explicit_port_counts=dict(bare_explicit_port_counts),
        explicit_ports=tuple(explicit_ports),
        schemes=tuple(schemes),
        bare_ipv4_hosts=seen_bare_ipv4,
    )


def parse_scan_target_specs(
    targets: str | None,
    *,
    policy: TargetParsePolicy | None = None,
    exclude_targets: str | Iterable[str] | None = None,
) -> list[ScanTargetSpec]:
    """Parse target tokens into normalized specs using one shared implementation."""

    if not targets:
        return []

    active_policy = policy or TargetParsePolicy()
    exclusions = parse_target_exclusions(exclude_targets)
    unique: list[ScanTargetSpec] = []
    seen_specs: set[str] = set()
    processed_files: set[str] = set()

    def _append_spec(spec: ScanTargetSpec) -> None:
        if exclusions.matches(spec.host):
            return
        key = spec.normalized_key or _make_normalized_key(
            host=spec.host,
            scheme=spec.scheme,
            port=spec.explicit_port,
            path=spec.path,
            query=spec.query,
            fragment=spec.fragment,
        )
        if key in seen_specs:
            return
        seen_specs.add(key)
        unique.append(spec)

    def _handle_network(item: str, source: str | None) -> None:
        try:
            expanded = _expand_network_targets(item, max_hosts=active_policy.max_network_hosts)
        except ValueError as exc:
            raise ValueError(f"invalid network target '{item}': {exc}") from exc
        for host in expanded:
            _append_spec(
                ScanTargetSpec(
                    host=host,
                    scheme=None,
                    explicit_port=None,
                    raw=item,
                    source=source or active_policy.source,
                    normalized_key=host,
                )
            )

    def _handle_ipv4_range(item: str, host_range: tuple[int, int], source: str | None) -> None:
        start, end = host_range
        count = end - start + 1
        if count > active_policy.max_network_hosts:
            raise ValueError(f"IPv4 range '{item}' expands to {count} hosts (limit: {active_policy.max_network_hosts})")
        for value in range(start, end + 1):
            host = str(ipaddress.IPv4Address(value))
            _append_spec(
                ScanTargetSpec(host=host, raw=item, source=source or active_policy.source, normalized_key=host)
            )

    _consume_target_tokens(
        targets,
        policy=active_policy,
        processed_files=processed_files,
        append_spec=_append_spec,
        handle_network=_handle_network,
        handle_ipv4_range=_handle_ipv4_range,
    )

    return unique


def collect_scan_target_specs(
    targets: str | None,
    max_network_hosts: int = DEFAULT_MAX_NETWORK_HOSTS,
    *,
    exclude_targets: str | Iterable[str] | None = None,
) -> list[ScanTargetSpec]:
    return parse_scan_target_specs(
        targets,
        policy=TargetParsePolicy(max_network_hosts=max_network_hosts),
        exclude_targets=exclude_targets,
    )


def chunked_hosts(hosts: Iterable[Any], size: int = DEFAULT_STREAM_TARGET_WINDOW_SIZE) -> Iterator[list[str]]:
    """Yield host strings in fixed-size batches. Shared helper used by stage_collect,
    exporters, and any future stage that needs to chunk a streaming host iterator."""
    chunk: list[str] = []
    for host in hosts:
        chunk.append(str(host))
        if len(chunk) >= size:
            yield chunk
            chunk = []
    if chunk:
        yield chunk


def collect_scan_targets(
    targets: str | None,
    max_network_hosts: int = DEFAULT_MAX_NETWORK_HOSTS,
    *,
    exclude_targets: str | Iterable[str] | None = None,
) -> list[str]:
    """Return unique host tokens through the canonical parser in URL-strip mode."""

    specs = parse_scan_target_specs(
        targets,
        policy=TargetParsePolicy(max_network_hosts=max_network_hosts, url_mode="strip"),
        exclude_targets=exclude_targets,
    )
    hosts: list[str] = []
    seen: set[str] = set()
    for spec in specs:
        if spec.host in seen:
            continue
        seen.add(spec.host)
        hosts.append(spec.host)
    return hosts


def collect_scan_ports(ports: str | None) -> list[int]:
    if not ports:
        return []

    unique: list[int] = []
    seen: set[int] = set()
    processed_files: set[str] = set()

    def _add_port(value: int) -> None:
        if value in seen:
            return
        seen.add(value)
        unique.append(value)

    def _consume_token(token: str) -> None:
        item = token.strip()
        if not item:
            return

        if os.path.isfile(item):
            real = os.path.realpath(item)
            if real in processed_files:
                return
            processed_files.add(real)
            with open(real, encoding="utf-8") as fh:
                for raw in fh:
                    clean = raw.split("#", 1)[0].strip()
                    if not clean:
                        continue
                    for part in clean.split(","):
                        _consume_token(part)
            return

        if "-" in item:
            left, right = item.split("-", 1)
            try:
                start = int(left.strip())
                end = int(right.strip())
            except ValueError as exc:
                raise ValueError(f"invalid port range '{item}'") from exc
            if start < 1 or start > 65535 or end < 1 or end > 65535:
                raise ValueError(f"port range '{item}' must be within 1..65535")
            if start > end:
                raise ValueError(f"port range '{item}' must be ascending")
            for port in range(start, end + 1):
                _add_port(port)
            return

        try:
            value = int(item)
        except ValueError as exc:
            raise ValueError(f"invalid port '{item}'") from exc
        if value < 1 or value > 65535:
            raise ValueError(f"port '{item}' must be within 1..65535")
        _add_port(value)

    for token in ports.split(","):
        _consume_token(token)

    return unique


def build_scan_execution_groups(
    target_specs: list[ScanTargetSpec],
    port_matrix: list[int],
    *,
    include_scheme_in_key: bool = True,
    include_matrix_ports_for_bare_explicit_targets: bool = False,
) -> list[ScanExecutionGroup]:
    if not target_specs:
        return []

    unique_ports = [int(port) for port in dict.fromkeys(port_matrix)]
    groups: dict[tuple[int, str | None], list[str]] = {}
    group_specs: dict[tuple[int, str | None], list[ScanTargetSpec]] = {}
    seen_group_hosts: set[tuple[int, str | None, str]] = set()

    for spec in target_specs:
        if spec.explicit_port is None:
            ports = unique_ports
        elif include_matrix_ports_for_bare_explicit_targets and spec.scheme is None:
            ports = list(dict.fromkeys((int(spec.explicit_port), *unique_ports)))
        else:
            ports = [int(spec.explicit_port)]
        for port in ports:
            scheme_hint = spec.scheme if include_scheme_in_key else None
            group_key = (int(port), scheme_hint)
            if group_key not in groups:
                groups[group_key] = []
                group_specs[group_key] = []
            host_key = (int(port), scheme_hint, spec.host)
            if host_key in seen_group_hosts:
                continue
            seen_group_hosts.add(host_key)
            groups[group_key].append(spec.host)
            group_specs[group_key].append(spec)

    result: list[ScanExecutionGroup] = []
    for (port, scheme_hint), hosts in groups.items():
        if not hosts:
            continue
        result.append(
            ScanExecutionGroup(
                hosts=hosts,
                port=port,
                scheme_hint=scheme_hint,
                target_specs=group_specs.get((port, scheme_hint), []),
            )
        )
    return result
