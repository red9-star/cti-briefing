"""Rebuild site/data.json from public sources. Needs only Python 3.9+.

  python3 build_data.py                       download everything
  python3 build_data.py kev.json attack.json  use local copies of the two large files

Sources: CISA Known Exploited Vulnerabilities (public domain) and
MITRE ATT&CK Enterprise (free to use with MITRE's copyright notice), exploit
likelihood (EPSS) from FIRST, and headlines with links from the feeds in FEEDS.
Article text is not copied. A feed that fails is reported and skipped.
"""
import datetime as dt
import json
import pathlib
import re
import sys
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from email.utils import parsedate_to_datetime

KEV = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"
ATTACK = ("https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
          "enterprise-attack/enterprise-attack.json")
EPSS = "https://api.first.org/data/v1/epss?limit=100&cve="
DAYS = 365
FEEDS = [  # name, feed address, host its links must point to
    ("The Hacker News", "https://feeds.feedburner.com/TheHackersNews", "thehackernews.com"),
    ("BleepingComputer", "https://www.bleepingcomputer.com/feed/", "www.bleepingcomputer.com"),
    ("CERT-EU", "https://cert.europa.eu/publications/security-advisories-rss", "cert.europa.eu"),
    ("CERT-Bund", "https://wid.cert-bund.de/content/public/securityAdvisory/rss", "wid.cert-bund.de"),
]
SEVERITY = {"niedrig": "Low", "mittel": "Medium", "hoch": "High", "kritisch": "Critical"}

# Words looked for in MITRE's description of each group. A match means the
# description mentions the sector or region, not that the group targets it today.
SECTORS = {
    "Financial services": r"financ(?:e|ial (?:sector|services|institutions?|organizations?|industry|companies))|bank|payment|insurance|cryptocurrency exchange|theft of cryptocurrency",
    "Government": r"government|ministr|diplomat|embass|military|defen[cs]e",
    "Energy and utilities": r"energy|utilit(?:y|ies)|oil|gas\b|electric|nuclear|petro|power (?:grid|sector)",
    "Healthcare": r"health|hospital|medical|pharma",
    "Manufacturing": r"manufactur|automotive|aerospace|semiconductor|engineering|chemical",
    "Technology": r"technology|software|\bIT\b|gaming|cloud|managed service",
    "Telecommunications": r"telecom",
    "Retail and hospitality": r"retail|hospitality|restaurant|hotel|gambling|casino",
    "Education and research": r"universit|education|academi|research (?:institut|organi)",
    "Transport and logistics": r"transport|maritime|aviation|airline|shipping|logistics",
}
REGIONS = {
    "Europe": r"\bEurop|\bEU\b|NATO|German|France|French|Ital(?:y|ian)|Spain|Spanish|Poland|Polish|United Kingdom|\bUK\b|British|Ukrain|Netherlands|Belgi|Swiss|Switzerland|Austria|Scandinavia|Norw|Swed|Balkan|Baltic",
    "North America": r"United States|\bU\.?S\.?\b|North America|Canad|American",
    "Latin America": r"Latin America|South America|Brazil|Mexic|Colombia|Chile|Ecuador|Argentin",
    "Middle East and Africa": r"Middle East|Israel|Saudi|Turk|Africa|Kuwait|Emirates|Lebanon|Egypt|Gulf|Palestin|Jordan",
    "Asia-Pacific": r"\bAsia|Japan|South Korea|Taiwan|India\b|Vietnam|Hong Kong|Australia|Philippines|Singapore|Thailand|Malaysia|Indonesia|Pakistan|Mongolia",
}


# The briefing picks headlines whose title or summary has one of these words.
# To change the sector or region, edit these lists and FOCUS in site/index.html.
NEWS_SECTOR = (r"\b(?:banks?|banking|bankers?|financ(?:e|ial)|fintechs?|payments?|insur(?:ers?|ance)|"
               r"credit unions?|stock exchanges?|card data|credit cards?|ATMs?|SWIFT|DORA|"
               r"crypto(?:currency)? (?:exchange|wallet|theft)\w*|Bank\w*|Finanz\w*|Zahlung\w*|"
               r"Versicherung\w*|Sparkasse\w*)\b")
NEWS_REGION = (r"\b(?:Europe(?:an)?|EU|Europol|ENISA|German[ys]?|France|French|Ital(?:y|ian)|Spain|Spanish|"
               r"Poland|Polish|Dutch|Netherlands|Belgi(?:um|an)|Swiss|Switzerland|Austrian?|Swed(?:en|ish)|"
               r"Norw(?:ay|egian)|Danish|Denmark|Finland|Finnish|Czech|Portugal|Portuguese|Irish|Ireland|"
               r"Greece|Greek|Romanian?|Hungar(?:y|ian)|Ukrain(?:e|ian)|UK|British|Britain|Luxembourg)\b")


def load(path, url):
    if path:
        return json.loads(pathlib.Path(path).read_text(encoding="utf-8"))
    with urllib.request.urlopen(url, timeout=120) as r:
        return json.load(r)


def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (feed reader)"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return r.read()


def read_feed(feed):
    name, url, host = feed
    raw = fetch(url)
    if b"<!DOCTYPE" in raw or b"<!ENTITY" in raw:
        raise ValueError("feed declares XML entities")
    items = []
    for it in ET.fromstring(raw).iter("item"):
        link = (it.findtext("link") or "").strip()
        title = re.sub(r"\s+", " ", it.findtext("title") or "").strip()
        if not title or urllib.parse.urlsplit(link)[:2] != ("https", host):
            continue
        when = it.findtext("pubDate").strip().replace("CEST", "+0200").replace("CET", "+0100")
        item = {"title": title, "url": link, "source": name,
                "time": parsedate_to_datetime(when).astimezone(dt.timezone.utc).isoformat(timespec="minutes")}
        words = title + " " + re.sub(r"<[^>]+>", " ", it.findtext("description") or "")
        item["sector"] = bool(re.search(NEWS_SECTOR, words))
        item["region"] = bool(re.search(NEWS_REGION, words))
        if name == "CERT-Bund":
            item["severity"] = SEVERITY.get((it.findtext("category") or "").strip())
            item["title"] = re.sub(r"^(\[[^\]]+\]\s*)+", "", title)
            item["update"] = title.startswith("[UPDATE]")
        items.append(item)
    return items


def attempt(job):
    label, fn, arg = job
    try:
        return label, fn(arg), None
    except Exception as e:  # one bad source must not stop the build
        return label, [], f"{type(e).__name__}: {e}"


def clean(text):
    text = re.sub(r"\(Citation:[^)]*\)", "", text or "")
    text = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", text)
    return re.sub(r"\s+", " ", text).strip()


def ext_id(obj):
    return next((r["external_id"] for r in obj.get("external_references", [])
                 if r.get("source_name") == "mitre-attack"), None)


def tags(text, table):
    return [k for k, rx in table.items() if re.search(rx, text, re.I if table is SECTORS else 0)]


def main():
    args = sys.argv[1:] + [None, None]
    kev, bundle = load(args[0], KEV), load(args[1], ATTACK)
    latest = max(v["dateAdded"] for v in kev["vulnerabilities"])
    since = (dt.date.fromisoformat(latest) - dt.timedelta(days=DAYS)).isoformat()
    flaws = [{
        "id": v["cveID"], "vendor": v["vendorProject"], "product": v["product"],
        "name": v["vulnerabilityName"], "text": clean(v["shortDescription"]),
        "action": clean(v["requiredAction"]), "added": v["dateAdded"], "due": v["dueDate"],
        "ransom": v["knownRansomwareCampaignUse"] == "Known",
    } for v in kev["vulnerabilities"] if v["dateAdded"] >= since]
    flaws.sort(key=lambda v: (v["added"], v["id"]), reverse=True)

    ids = [f["id"] for f in flaws]
    jobs = [(f[0], read_feed, f) for f in FEEDS]
    jobs += [("EPSS", lambda u: json.loads(fetch(u))["data"], EPSS + ",".join(ids[i:i + 100]))
             for i in range(0, len(ids), 100)]
    news, scores, failed = [], {}, []
    with ThreadPoolExecutor(8) as pool:
        for label, rows, error in pool.map(attempt, jobs):
            if error:
                failed.append(label)
                print("Skipped", label, "-", error, file=sys.stderr)
            elif label == "EPSS":
                scores.update({x["cve"]: float(x["epss"]) for x in rows})
            else:
                news += rows
    news.sort(key=lambda x: x["time"], reverse=True)
    for f in flaws:
        f["epss"] = scores.get(f["id"])

    live = {o["id"]: o for o in bundle["objects"]
            if not o.get("revoked") and not o.get("x_mitre_deprecated")}
    uses, fixes = defaultdict(set), defaultdict(set)
    for o in live.values():
        if o["type"] != "relationship":
            continue
        a, b = live.get(o["source_ref"]), live.get(o["target_ref"])
        if not a or not b or b["type"] != "attack-pattern":
            continue
        if o["relationship_type"] == "uses" and a["type"] == "intrusion-set":
            uses[a["id"]].add(ext_id(b))
        elif o["relationship_type"] == "mitigates":
            fixes[ext_id(b)].add(a["name"])

    groups = []
    for o in live.values():
        if o["type"] != "intrusion-set":
            continue
        text = clean(o.get("description"))
        groups.append({
            "id": ext_id(o), "name": o["name"], "text": text,
            "aka": [x for x in o.get("aliases", []) if x != o["name"]],
            "sectors": tags(text, SECTORS), "regions": tags(text, REGIONS),
            "tech": sorted(uses[o["id"]]), "modified": o["modified"][:10],
        })
    groups.sort(key=lambda g: (-len(g["tech"]), g["name"]))

    used = {t for g in groups for t in g["tech"]}
    names = {ext_id(o): o for o in live.values() if o["type"] == "attack-pattern"}
    tech = {}
    for t in sorted(used):
        o = names[t]
        parent = names.get(t.split(".")[0]) if "." in t else None
        tech[t] = {
            "name": (parent["name"] + ": " if parent else "") + o["name"],
            "tactic": o["kill_chain_phases"][0]["phase_name"].replace("-", " "),
            "fix": sorted(fixes[t])[:4],
        }
    version = next(o["x_mitre_version"] for o in bundle["objects"] if o["type"] == "x-mitre-collection")
    out = {"kevReleased": kev["dateReleased"][:10], "kevTotal": len(kev["vulnerabilities"]),
           "since": since, "attack": version, "sectors": list(SECTORS), "regions": list(REGIONS),
           "built": dt.datetime.now(dt.timezone.utc).isoformat(timespec="minutes"),
           "failed": sorted(set(failed)), "news": news, "flaws": flaws, "groups": groups, "tech": tech}
    (pathlib.Path(__file__).parent / "site" / "data.json").write_text(
        json.dumps(out, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    print(len(news), "headlines,", len(scores), "scores,", len(flaws), "flaws,", len(groups), "groups,", len(tech), "techniques")


if __name__ == "__main__":
    main()
