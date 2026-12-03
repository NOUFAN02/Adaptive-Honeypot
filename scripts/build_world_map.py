"""Build dashboard/static/world.json from Natural Earth country shapes.

Only needed to regenerate the bundled map; the dashboard never downloads it.
Natural Earth data is public domain (https://www.naturalearthdata.com).

    curl -LO https://raw.githubusercontent.com/nvkelso/natural-earth-vector/master/geojson/ne_50m_admin_0_countries.geojson
    python3 -m scripts.build_world_map ne_50m_admin_0_countries.geojson

Output: equirectangular projection, 1000 px wide, latitude 85N..58S
(Antarctica dropped). Each country has an SVG path, a label point and its
name, keyed by ISO 3166-1 alpha-2 code.
"""

import json
import sys
from pathlib import Path

WIDTH = 1000
NORTH, SOUTH = 85.0, -58.0
HEIGHT = round(WIDTH * (NORTH - SOUTH) / 360)
MIN_STEP = 0.7          # drop points closer than this (px) to the previous one

OUT = Path(__file__).resolve().parent.parent / "dashboard" / "static" / "world.json"


def project(lon, lat):
    lat = max(SOUTH, min(NORTH, lat))
    return (lon + 180) / 360 * WIDTH, (NORTH - lat) / (NORTH - SOUTH) * HEIGHT


def ring_path(ring):
    points = []
    for lon, lat in ring:
        x, y = project(lon, lat)
        if points and abs(x - points[-1][0]) < MIN_STEP and abs(y - points[-1][1]) < MIN_STEP:
            continue
        points.append((x, y))
    if len(points) < 3:
        return ""
    xs = [p[0] for p in points]
    ys = [p[1] for p in points]
    if max(xs) - min(xs) < 1.2 and max(ys) - min(ys) < 1.2:
        return ""      # specks are shown as a dot by the dashboard instead
    return "M" + "L".join(f"{x:.1f},{y:.1f}" for x, y in points) + "Z"


def main(source):
    data = json.loads(Path(source).read_text(encoding="utf-8"))
    countries = {}
    for feature in data["features"]:
        p = feature["properties"]
        code = p.get("ISO_A2_EH") or p.get("ISO_A2")
        if not code or code == "-99" or code == "AQ":
            continue
        geometry = feature["geometry"]
        polygons = geometry["coordinates"] if geometry["type"] == "MultiPolygon" else [geometry["coordinates"]]
        path = "".join(ring_path(polygon[0]) for polygon in polygons)
        x, y = project(p["LABEL_X"], p["LABEL_Y"])
        entry = countries.setdefault(code, {"name": p.get("NAME_EN") or p["NAME"], "d": "", "x": round(x, 1), "y": round(y, 1)})
        entry["d"] += path

    OUT.write_text(json.dumps({
        "width": WIDTH, "height": HEIGHT,
        "source": "Natural Earth 1:50m admin-0 countries (public domain)",
        "countries": countries,
    }, separators=(",", ":"), ensure_ascii=False), encoding="utf-8")
    print(f"[+] {len(countries)} countries -> {OUT} ({OUT.stat().st_size // 1024} KB)")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(sys.argv[1])
