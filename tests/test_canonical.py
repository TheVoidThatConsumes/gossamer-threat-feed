from gossamer_feed import canonical


def test_canonical_deterministic():
    obj = {"b": 2, "a": 1, "nested": {"z": 3, "a": 4}, "arr": [3, 1, 2]}
    out1 = canonical.canonical_bytes(obj)
    out2 = canonical.canonical_bytes(obj)
    assert out1 == out2
    assert out1 == b'{"a":1,"arr":[3,1,2],"b":2,"nested":{"a":4,"z":3}}'


def test_canonical_key_sort_utf16():
    # uppercase sorts before lowercase in UTF-16 code units
    obj = {"Z": 0, "a": 1}
    assert canonical.canonical_bytes(obj) == b'{"Z":0,"a":1}'


def test_canonical_strings_escaped():
    obj = {"k": "line\nbreak\tand\"quote"}
    out = canonical.canonical_bytes(obj)
    assert b"\\n" in out and b"\\t" in out and b'\\"' in out