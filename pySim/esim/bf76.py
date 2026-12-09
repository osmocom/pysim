from dataclasses import dataclass
from osmocom.utils import h2b, b2h
from osmocom.tlv import bertlv_encode_one, bertlv_parse_one

class Bf76:
    """Simple encoder of the BF76 special tag, a.k.a. Android proprietary info in eSIM profile metadata."""

    @dataclass
    class Entry:
        sha : str = None
        name : str = None

        def encode(self):
            return Bf76.encode_entry(self.sha, self.name)

    def __init__(self):
        self.entries = []

    def add(self, entry : Bf76.Entry):
        self.entries.append(entry)

    @staticmethod
    def encode_entry(sha, name):
        if isinstance(sha, str):
            sha = ''.join(c for c in sha if not c.isspace())
            sha = bytes(h2b(sha))
        elif isinstance(sha, bytearray):
            sha = bytes(sha)
        assert isinstance(sha, bytes)
        if len(sha) not in (20, 32):
            raise ValueError("Need either a SHA2 hash with 32 octets, or a SHA1 hash with 20 octets."
                             f" Found {len(sha)} octets: {b2h(sha)!r}.")
        entry_bytes = bertlv_encode_one(0xc1, sha)

        if name:
            if isinstance(name, str):
                name = name.encode('ascii')
            assert isinstance(name, bytes)
            assert len(name) <= 127

            entry_bytes += bertlv_encode_one(0xca, name)

        e1_bytes = bertlv_encode_one(0xe1, entry_bytes)

        db_content = bytes.fromhex("0000000000000001")
        db_bytes = bertlv_encode_one(0xdb, db_content)

        e3_bytes = bertlv_encode_one(0xe3, db_bytes)

        e2_content = e1_bytes + e3_bytes
        return bertlv_encode_one(0xe2, e2_content)

    def encode_entries(self):
        if not self.entries:
            return None
        return b''.join(entry.encode() for entry in self.entries)

    def encode(self):
        if not self.entries:
            return None
        return bertlv_encode_one(0xbf76, self.encode_entries())
