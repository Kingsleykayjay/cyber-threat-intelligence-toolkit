"""Validate and summarize fictional CTI training registers without network access."""
import argparse
import csv
import ipaddress
import re
from collections import Counter
from pathlib import Path

FIELDS = ("indicator", "type", "source", "confidence", "status", "synthetic", "note")
CONFIDENCE = {"low", "moderate", "high"}
STATUS = {"unverified", "corroborated", "disproved"}
DOC_NETS = tuple(ipaddress.ip_network(n) for n in
                 ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"))
DOMAIN = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+example", re.ASCII)


def validate(rows):
    """Return a list of row-specific validation errors."""
    errors, seen = [], set()
    for number, row in enumerate(rows, start=2):
        problems = []
        if any(not isinstance(row.get(f), str) or not row[f].strip() for f in FIELDS):
            errors.append(f"Row {number}: missing required value")
            continue
        if row["synthetic"].strip().lower() != "true":
            problems.append("synthetic must be true")
        kind, value = row["type"].strip().lower(), row["indicator"].strip().lower()
        if kind == "ipv4":
            try:
                ip = ipaddress.IPv4Address(value)
                if not any(ip in n for n in DOC_NETS):
                    problems.append("only documentation-range IPv4 is accepted")
            except ValueError:
                problems.append("invalid IPv4")
        elif kind == "domain":
            if len(value) > 253 or not DOMAIN.fullmatch(value):
                problems.append("only reserved .example domains are accepted")
        else:
            problems.append("unsupported indicator type")
        if row["confidence"].strip().lower() not in CONFIDENCE:
            problems.append("invalid confidence")
        if row["status"].strip().lower() not in STATUS:
            problems.append("invalid verification status")
        key = (kind, value)
        if key in seen:
            problems.append("duplicate indicator")
        seen.add(key)
        if problems:
            errors.append(f"Row {number}: " + "; ".join(problems))
    return errors


def load(path):
    with Path(path).open(encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle)
        if tuple(reader.fieldnames or ()) != FIELDS:
            raise ValueError("CSV columns must match the documented schema in order")
        rows = list(reader)
        if not rows:
            raise ValueError("CSV is empty")
        if any(None in row for row in rows):
            raise ValueError("CSV has extra fields")
        return rows


def summarize(rows):
    """Summarize validated records; confidence is not an attribution probability."""
    return {
        "total": len(rows),
        **{field: dict(sorted(Counter(row[field].strip().lower() for row in rows).items()))
           for field in ("type", "confidence", "status")},
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv_path", help="CSV containing fictional training records")
    args = parser.parse_args(argv)
    try:
        rows = load(args.csv_path)
        errors = validate(rows)
        if errors:
            for error in errors:
                print(error)
            return 1
    except (OSError, ValueError, UnicodeError, csv.Error) as exc:
        print(f"Unable to read register: {exc}")
        return 1
    import json
    print(json.dumps(summarize(rows), indent=2))
    print("Training records only; no maliciousness or actor attribution established.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
