"""gossamer_feed — signed, deterministic threat-feed snapshots.

Offline by default; online only to fetch public, verifiable inputs.
Nothing internal leaves; nothing unverified is published; every failure
fails closed.

The feed is not a news stream. It is a signed, deterministic dataset of
facts about public vulnerabilities, which an offline consumer matches
against its own code and turns into fact cards.
"""
from ._version import __version__

__all__ = ["__version__"]