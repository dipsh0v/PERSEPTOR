"""Windows event records (evtx's JSON rendering) as compact {ch, id, p, d} dicts."""

MAX_VALUE = 32_000  # script blocks run long; the command a rule looks for may be near the end


def _text(v):
    """A value from evtx's JSON: plain, or {"#text": …, "#attributes": …}."""
    if isinstance(v, dict):
        return v.get("#text", "")
    return v


def record_to_compact(record: dict) -> dict:
    ev = record.get("Event") or {}
    system = ev.get("System") or {}
    out = {
        "ch": system.get("Channel", ""),
        "id": int(_text(system.get("EventID")) or 0),
        "p": ((system.get("Provider") or {}).get("#attributes") or {}).get("Name", ""),
        "d": {},
    }
    data = ev.get("EventData") or ev.get("UserData") or {}
    if isinstance(data, dict):
        items = data.get("Data") if "Data" in data and len(data) <= 2 else None
        if isinstance(items, list):  # unnamed <Data> elements
            for n, item in enumerate(items):
                out["d"][f"Data{n}"] = _text(item)
        else:
            for k, v in data.items():
                if k.startswith("#"):
                    continue
                if isinstance(v, dict) and not ("#text" in v or "#attributes" in v):
                    for k2, v2 in v.items():  # UserData nests one element deeper
                        if not k2.startswith("#"):
                            out["d"][k2] = _text(v2)
                else:
                    out["d"][k] = _text(v)
    out["d"] = {k: (str(v)[:MAX_VALUE] if v is not None else None) for k, v in out["d"].items()}
    return out
