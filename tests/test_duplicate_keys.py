"""Duplicate object keys are rejected by the strict reader (spec section 2, "Reading files").

The recorder never writes a duplicate key, so a line that has one was not written by the recorder. If the later
key won silently, the parsed record (and its hash and signature) would be unchanged while the raw line said
something else to anyone reading it with grep or a first-key-wins parser. Vector 37 covers the same case for
both verifiers; these tests pin the Python reader directly.
"""
import json

import pytest

from auditrail._strict import parse_object


@pytest.mark.parametrize("text", [
    '{"a":1,"a":2}',
    '{"decision":"deny","decision":"allow"}',
    '{"a":1,"a":1}',                          # same value twice is still not what the recorder writes
    '{"args":{"x":1,"x":2}}',                 # nested object
    '{"args":[{"x":1},{"y":1,"y":2}]}',       # object inside an array
    '{"a":1,"\\u0061":2}',                    # same key after escape decoding
])
def test_duplicate_key_is_rejected(text):
    with pytest.raises(ValueError):
        parse_object(text)


@pytest.mark.parametrize("text", [
    '{"a":1,"b":2}',
    '{"args":{"x":1},"result":{"x":1}}',      # same key in two different objects is fine
    '{"args":[{"x":1},{"x":2}]}',
    '{"a":1,"A":2}',                          # keys are compared exactly, not case-folded
    '{"\\u00e9":1,"e\\u0301":2}',             # NFC and NFD are different keys (no normalisation)
])
def test_distinct_keys_are_accepted(text):
    assert parse_object(text) == json.loads(text)
