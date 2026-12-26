from gossamer_feed import normalize


def test_pep503():
    assert normalize.normalize_name("Typing_Extensions", "PyPI") == "typing-extensions"
    assert normalize.normalize_name("foo.bar", "pypi") == "foo-bar"


def test_npm_lower():
    assert normalize.normalize_name("Lodash", "npm") == "lodash"


def test_crates_lower():
    assert normalize.normalize_name("Serde", "crates.io") == "serde"


def test_canonical_ecosystem():
    assert normalize.canonical_ecosystem("crates.io") == "rust"
    assert normalize.canonical_ecosystem("PyPI") == "PyPI"
    assert normalize.from_osv_ecosystem("crates.io") == "rust"