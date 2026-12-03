"""Offline IP -> country / network (ASN) lookups.

Attacker IPs are never sent to any online service: lookups use a local copy
of the free DB-IP "lite" databases (CC BY 4.0, https://db-ip.com), stored in
database/geoip.db.

    python3 -m backend.geoip --update                 download this month's data (about 30 MB)
    python3 -m backend.geoip --import a.csv.gz b.csv.gz   use files copied in by hand
    python3 -m backend.geoip 8.8.8.8                  look one address up

If the honeypot VM has no internet access, download these two files on another
machine and copy them over (use the current year and month):
    https://download.db-ip.com/free/dbip-country-lite-YYYY-MM.csv.gz
    https://download.db-ip.com/free/dbip-asn-lite-YYYY-MM.csv.gz
"""

import argparse
import csv
import datetime
import gzip
import io
import ipaddress
import os
import sqlite3
import sys
import urllib.request

from backend.config import GEOIP_DB

URL = "https://download.db-ip.com/free/dbip-{kind}-lite-{month}.csv.gz"
ATTRIBUTION = "IP geolocation by DB-IP (db-ip.com), CC BY 4.0"


def _key(address):
    """16-byte big-endian key; IPv4 is stored IPv4-mapped so both sort together."""
    ip = ipaddress.ip_address(address)
    if ip.version == 4:
        ip = ipaddress.IPv6Address(b"\0" * 10 + b"\xff\xff" + ip.packed)
    return ip.packed


def scope_of(address):
    """'public', 'private' (LAN, loopback, documentation ...) or 'invalid'."""
    try:
        ip = ipaddress.ip_address(address)
    except (TypeError, ValueError):
        return "invalid"
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return "public" if ip.is_global else "private"


class GeoIP:
    """Read-only lookups against database/geoip.db. Works (returning nothing) when it is missing."""

    def __init__(self, path=GEOIP_DB):
        self.path = path
        self.db = None
        self.version = None
        if os.path.exists(path):
            self.db = sqlite3.connect(f"file:{path}?mode=ro", uri=True, check_same_thread=False)
            row = self.db.execute("SELECT value FROM meta WHERE key = 'version'").fetchone()
            self.version = row[0] if row else "unknown"

    @property
    def loaded(self):
        return self.db is not None

    def lookup(self, address):
        """{'scope', 'country_code', 'asn', 'as_org'} - unknown fields are None."""
        result = {"scope": scope_of(address), "country_code": None, "asn": None, "as_org": None}
        if result["scope"] != "public" or not self.db:
            return result
        key = _key(address)
        row = self.db.execute(
            "SELECT end, cc FROM country WHERE start <= ? ORDER BY start DESC LIMIT 1", (key,)).fetchone()
        if row and row[0] >= key and row[1] not in ("ZZ", ""):
            result["country_code"] = row[1]
        row = self.db.execute(
            "SELECT end, asn, org FROM asn WHERE start <= ? ORDER BY start DESC LIMIT 1", (key,)).fetchone()
        if row and row[0] >= key:
            result["asn"], result["as_org"] = row[1], row[2]
        return result


# ----------------------------------------------------------------------
# Building geoip.db
# ----------------------------------------------------------------------

def _rows(handle):
    for row in csv.reader(io.TextIOWrapper(handle, encoding="utf-8", newline="")):
        if len(row) >= 3:
            try:
                yield (_key(row[0]), _key(row[1]), *row[2:])
            except ValueError:
                continue


def build(country_file, asn_file, version):
    """Load the two DB-IP CSV(.gz) files into a fresh geoip.db (atomic replace)."""

    GEOIP_DB.parent.mkdir(parents=True, exist_ok=True)
    tmp = GEOIP_DB.with_suffix(".tmp")
    if tmp.exists():
        tmp.unlink()
    db = sqlite3.connect(tmp)
    db.executescript("""
        CREATE TABLE country (start BLOB PRIMARY KEY, end BLOB, cc TEXT) WITHOUT ROWID;
        CREATE TABLE asn (start BLOB PRIMARY KEY, end BLOB, asn INTEGER, org TEXT) WITHOUT ROWID;
        CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT);
    """)
    opener = lambda p: gzip.open(p, "rb") if str(p).endswith(".gz") else open(p, "rb")
    with opener(country_file) as f:
        db.executemany("INSERT OR REPLACE INTO country VALUES (?, ?, ?)", ((s, e, r[0]) for s, e, *r in _rows(f)))
    with opener(asn_file) as f:
        db.executemany("INSERT OR REPLACE INTO asn VALUES (?, ?, ?, ?)",
                       ((s, e, int(r[0]) if r[0].isdigit() else None, r[1] if len(r) > 1 else None)
                        for s, e, *r in _rows(f)))
    db.executemany("INSERT INTO meta VALUES (?, ?)", [("version", version), ("attribution", ATTRIBUTION)])
    counts = db.execute("SELECT (SELECT COUNT(*) FROM country), (SELECT COUNT(*) FROM asn)").fetchone()
    db.commit()
    db.close()
    os.replace(tmp, GEOIP_DB)
    print(f"[+] GeoIP database ready: {GEOIP_DB} ({counts[0]:,} country ranges, {counts[1]:,} network ranges, {version})")


def update():
    """Download this month's DB-IP lite files (or last month's, early in a month)."""

    today = datetime.date.today()
    last_month = (today.replace(day=1) - datetime.timedelta(days=1))
    download_dir = GEOIP_DB.parent / "geoip-download"
    download_dir.mkdir(parents=True, exist_ok=True)
    for month in (today.strftime("%Y-%m"), last_month.strftime("%Y-%m")):
        try:
            paths = []
            for kind in ("country", "asn"):
                url = URL.format(kind=kind, month=month)
                path = download_dir / f"dbip-{kind}-lite-{month}.csv.gz"
                print(f"[+] Downloading {url}")
                request = urllib.request.Request(url, headers={"User-Agent": "geoip-updater"})
                with urllib.request.urlopen(request, timeout=60) as response, open(path, "wb") as out:
                    while chunk := response.read(1 << 20):
                        out.write(chunk)
                paths.append(path)
        except OSError as error:
            print(f"[!] {month}: {error}")
            continue
        build(paths[0], paths[1], f"DB-IP lite {month}")
        for path in paths:
            path.unlink()
        return True
    print("[-] Could not download the GeoIP data. See the top of backend/geoip.py for the offline method.")
    return False


def main():
    parser = argparse.ArgumentParser(description="Offline GeoIP for the honeypot dashboard.")
    parser.add_argument("--update", action="store_true", help="download the DB-IP lite databases")
    parser.add_argument("--import", dest="files", nargs=2, metavar=("COUNTRY_CSV", "ASN_CSV"),
                        help="build from dbip-country-lite and dbip-asn-lite files you downloaded")
    parser.add_argument("ip", nargs="*", help="addresses to look up")
    args = parser.parse_args()

    if args.update and not update():
        sys.exit(1)
    if args.files:
        name = os.path.basename(args.files[0])
        build(args.files[0], args.files[1], f"DB-IP lite {name[18:25] if name.startswith('dbip-country-lite-') else name}")
    if args.ip:
        geo = GeoIP()
        if not geo.loaded:
            print("[!] No GeoIP database yet - run: python3 -m backend.geoip --update")
        for address in args.ip:
            print(address, geo.lookup(address))
    if not (args.update or args.files or args.ip):
        parser.print_help()


if __name__ == "__main__":
    main()
