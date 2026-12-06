"""Deterministic all-product labels for a caller-owned large wire-mock stand.

This prepares labels only: it opens no sockets and runs no scanner. The stand
uses scan_corpus.serve_corpus_connection for an assigned product; expected labels
are never computed from production classifiers. Unassigned ports are negatives
selected independently by the stand (silence, SSH, generic HTTP, auth gates).
"""

from __future__ import annotations

import random
from collections import Counter
from collections.abc import Sequence
from typing import Any

from tests.scan_corpus import ALL_PRODUCTS


def scale_product_assignments(ports: Sequence[int], *, replicas: int = 3, seed: int = 421264) -> dict[int, str]:
    if any(type(port) is not int or not 1 <= port <= 65535 for port in ports):
        raise ValueError("ports must be unique TCP port integers")
    ordered = sorted(ports)
    width = len(ALL_PRODUCTS)
    if replicas < 1 or len(ordered) < width * replicas:
        raise ValueError("each replica needs a separate port for every product")
    if len(set(ordered)) != len(ordered) or any(type(port) is not int or not 1 <= port <= 65535 for port in ordered):
        raise ValueError("ports must be unique TCP port integers")
    rng = random.Random(seed)
    assignments: dict[int, str] = {}
    for replica in range(replicas):
        start = replica * len(ordered) // replicas
        end = (replica + 1) * len(ordered) // replicas
        products = list(ALL_PRODUCTS)
        rng.shuffle(products)
        for index, product in enumerate(products):
            position = start + (2 * index + 1) * (end - start) // (2 * width)
            assignments[ordered[position]] = product
    assert len(assignments) == width * replicas
    return assignments


NEGATIVE_PROFILES = ("http_404", "generic_version_json", "ssh_banner", "opaque_auth_wall")


def build_scale_manifest(
    ports: Sequence[int], *, host: str = "127.0.0.1", replicas: int = 3, seed: int = 421264
) -> dict[str, Any]:
    """Prepare expected labels and commands without opening a socket.

    Opaque auth walls have no claimed product: must_not_identify is not a demand
    that the scanner invent an absence verdict instead of honest unverified.
    """
    if not host or any(character.isspace() or character in "/?#@" for character in host):
        raise ValueError("expected one host without URL syntax")
    labels = scale_product_assignments(ports, replicas=replicas, seed=seed)
    authority = f"[{host}]" if ":" in host else host
    targets = []
    expected = []
    negative_index = 0
    for port in sorted(ports):
        product = labels.get(port)
        if product is not None:
            profile = "product"
            expected.append({"module": product, "host": host, "port": port})
        else:
            profile = NEGATIVE_PROFILES[negative_index % len(NEGATIVE_PROFILES)]
            negative_index += 1
        targets.append(
            {
                "host": host,
                "port": port,
                "target": f"{authority}:{port}",
                "profile": profile,
                "product": product,
                "expectation": "identify_exact_module" if product is not None else "must_not_identify",
            }
        )
    return {
        "schema_version": 1,
        "kind": "wire_mock_layout_not_runtime_evidence",
        "modules": list(ALL_PRODUCTS),
        "targets": targets,
        "target_count": len(targets),
        "logical_checks": len(targets) * len(ALL_PRODUCTS),
        "expected": expected,
        "expected_count": len(expected),
        "profile_counts": dict(Counter(row["profile"] for row in targets)),
        "module_config": {"oracle": {"protocol": "tcp", "service": "FREEPDB1"}, "grpc": {"plaintext": True}},
        "replicas": replicas,
        "seed": seed,
        "run_status": "not_run",
        "notes": [
            "Prepare listener fixtures separately; this function opens no port and starts no scanner.",
            "A 504-target quality corpus is not a substitute for 50000-target resource measurements.",
            "Generic401/403 never proves product absence; report unresolved classifications separately.",
        ],
    }
