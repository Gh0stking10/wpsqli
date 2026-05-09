"""
Report writer — emits findings/results in JSON, HTML, or Markdown.
"""
import json
from dataclasses import asdict, is_dataclass
from pathlib import Path


def _serialize(obj):
    if is_dataclass(obj):
        return asdict(obj)
    if isinstance(obj, list):
        return [_serialize(o) for o in obj]
    if isinstance(obj, dict):
        return {k: _serialize(v) for k, v in obj.items()}
    return obj


class ReportWriter:

    @staticmethod
    def auto(data, path):
        """Dispatch by file extension. Unknown extensions get JSON content
        written to the EXACT path the caller asked for — never silently
        renamed to `path + .json` (that hides empty output files)."""
        ext = Path(path).suffix.lower()
        if ext == ".json":
            return ReportWriter.json(data, path)
        if ext in (".html", ".htm"):
            return ReportWriter.html(data, path)
        if ext == ".md":
            return ReportWriter.markdown(data, path)
        return ReportWriter.json(data, path)

    @staticmethod
    def json(data, path):
        with open(path, "w") as f:
            json.dump(_serialize(data), f, indent=2, default=str)

    @staticmethod
    def markdown(data, path):
        d = _serialize(data)
        lines = ["# wpsqli report", ""]
        if isinstance(d, list):
            for item in d:
                lines.append(f"## {item.get('vector','?')} — {item.get('technique','?')}")
                for k, v in item.items():
                    lines.append(f"- **{k}**: `{v}`")
                lines.append("")
        else:
            for k, v in d.items():
                lines.append(f"- **{k}**: `{v}`")
        Path(path).write_text("\n".join(lines))

    @staticmethod
    def html(data, path):
        d = _serialize(data)
        body = "<pre>" + json.dumps(d, indent=2, default=str) + "</pre>"
        html = f"<html><head><title>wpsqli report</title></head><body>{body}</body></html>"
        Path(path).write_text(html)
