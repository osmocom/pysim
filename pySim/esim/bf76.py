from dataclasses import dataclass
from osmocom.utils import h2b, b2h
from osmocom.tlv import bertlv_encode_one, bertlv_parse_one_rawtag

class Bf76:
    """Simple encoder of the BF76 special tag, a.k.a. Android proprietary info in eSIM profile metadata."""

    @dataclass
    class Entry:
        sha : str = None
        name : str = None

        def encode(self):
            return Bf76.encode_entry(self.sha, self.name)

        def __str__(self):
            if self.name:
                return f"{self.sha} {self.name}"
            return f"{self.sha}"

    def __init__(self):
        self.entries = []

    def add(self, entry : "Bf76.Entry"):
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

    @staticmethod
    def decode_entry(data: bytes) -> ("Bf76.Entry", bytes):
        def expect_tag(xtag, next_data, optional=False):
            if not next_data:
                if optional:
                    return None, None
                raise ValueError(f"expected tag {xtag}, got end-of-data")
            tag, _len, val, data_remain = bertlv_parse_one_rawtag(next_data)
            if tag != xtag:
                if optional:
                    return None, next_data
                raise ValueError(f"expected tag {xtag}, got {tag}")
            return val, data_remain

        e2, remain = expect_tag(0xe2, data)
        e1, e2_remain = expect_tag(0xe1, e2)
        c1, e1_remain = expect_tag(0xc1, e1)
        ca, e1_remain = expect_tag(0xca, e1_remain, optional=True)

        if ca:
            ca = ca.decode()
        return Bf76.Entry(sha=b2h(c1), name=ca), remain

    def encode_entries(self):
        if not self.entries:
            return None
        return b''.join(entry.encode() for entry in self.entries)

    def decode_entries(self, data):
        remain = data
        while remain:
            entry, remain = Bf76.decode_entry(remain)
            self.add(entry)

    def encode(self):
        if not self.entries:
            return None
        return bertlv_encode_one(0xbf76, self.encode_entries())

    def decode(self, data):
        tag, _len, val, remain = bertlv_parse_one_rawtag(data)
        if tag != 0xbf76:
            raise ValueError(f"Expecting tag 0xbf76, not {tag}")
        self.decode_entries(val)

    def __str__(self):
        if not self.entries:
            return ""
        return '\n'.join(str(e) for e in self.entries)
