"""Known complete wire fixtures; expected verdicts live in the calling tests."""

import base64
import re


def clickhouse_probe_rows(query: str) -> list[list[str]]:
    capture = re.search(r"RP:([0-9a-f]+):STATUS", query)
    marker = re.search(r"redposture_exec_probe_[0-9a-f]{24}", query)
    assert capture is not None and marker is not None
    prefix = "RP:" + capture[1] + ":"
    stdout = marker[0].encode()
    return [
        [line]
        for line in [
            prefix + "STATUS:0",
            prefix + f"STDOUT:{len(stdout)}",
            base64.b64encode(stdout).decode(),
            prefix + "ENDSTDOUT",
            prefix + "STDERR:0",
            "",
            prefix + "ENDSTDERR",
            prefix + "END",
        ]
    ]
