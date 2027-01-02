"""What the bridge from Rust logs to Python ``logging`` hands on.

Regression (API-1, API-2, third review): every seer-core record reached
Python ``logging`` verbatim. hickory logs each DNS query name, so the
Spamhaus DQS key landed in seer-api's and seer-mcp's logs; and a span field
holding a caller's raw input could carry a newline, forging a log line of
its own. The bridge now cuts the key and keeps each record to one line.

The key is read from the environment once per process, so the check runs in
a fresh interpreter with ``SEER_SPAMHAUS_DQS_KEY`` set.
"""

import ast
import os
import subprocess
import sys

KEY = "testkey0123456789abcdefgh"

_PROBE = r"""
import logging, sys
records = []
class Keep(logging.Handler):
    def emit(self, record):
        records.append(record.getMessage())
logging.basicConfig(level=logging.DEBUG, handlers=[Keep()])
from seer._seer import _log_for_test
_log_for_test(sys.argv[1])
for message in records:
    print(repr(message))
"""


def _bridge(text: str) -> list[str]:
    env = dict(os.environ, SEER_SPAMHAUS_DQS_KEY=KEY)
    out = subprocess.run(
        [sys.executable, "-c", _PROBE, text],
        env=env,
        capture_output=True,
        text=True,
        check=True,
        timeout=60,
    )
    return [ast.literal_eval(line) for line in out.stdout.splitlines()]


def test_the_spamhaus_key_never_reaches_python_logging():
    messages = _bridge(f"querying: 2.0.0.127.{KEY}.sbl-xbl.dq.spamhaus.net A")
    assert messages == ["querying: 2.0.0.127.<key>.sbl-xbl.dq.spamhaus.net A"]


def test_a_caller_cannot_forge_a_log_line():
    messages = _bridge("x.com\nCRITICAL seer_api forged\r\x1b[31mred\u202e")
    assert len(messages) == 1
    (message,) = messages
    assert "\n" not in message and "\r" not in message and "\x1b" not in message
    assert "\u202e" not in message
    assert message == "x.com\\nCRITICAL seer_api forged\\r[31mred"
