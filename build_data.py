"""Rebuild site/data.json from public sources. Needs only Python 3.9+.

  python3 build_data.py                       download everything
  python3 build_data.py kev.json attack.json  use local copies of the two large files

Sources: CISA Known Exploited Vulnerabilities (public domain) and
MITRE ATT&CK Enterprise (free to use with MITRE's copyright notice), exploit
likelihood (EPSS) from FIRST, and headlines with links from the feeds in FEEDS.
Article text is not copied. A feed that fails is reported and skipped.
"""
import datetime as dt
import html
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
NEWS_DAYS = 45  # older headlines are left out
# name, group, language, feed address, hosts its links may point to
FEEDS = [
    ("CERT-EU", "Official", "en", "https://cert.europa.eu/publications/security-advisories-rss", "cert.europa.eu"),
    ("CERT-EU", "Official", "en", "https://cert.europa.eu/publications/threat-intelligence-rss", "cert.europa.eu"),
    ("CERT-Bund", "Official", "de", "https://wid.cert-bund.de/content/public/securityAdvisory/rss", "wid.cert-bund.de"),
    ("CERT-FR", "Official", "fr", "https://cert.cyber.gouv.fr/alerte/feed/", "www.cert.cyber.gouv.fr"),
    ("CERT-FR", "Official", "fr", "https://cert.cyber.gouv.fr/cti/feed/", "www.cert.cyber.gouv.fr"),
    ("NCSC UK", "Official", "en", "https://www.ncsc.gov.uk/api/1/services/v1/all-rss-feed.xml", "www.ncsc.gov.uk"),
    ("CISA", "Official", "en", "https://www.cisa.gov/cybersecurity-advisories/all.xml", "www.cisa.gov"),
    ("The Hacker News", "News", "en", "https://feeds.feedburner.com/TheHackersNews", "thehackernews.com"),
    ("BleepingComputer", "News", "en", "https://www.bleepingcomputer.com/feed/", "www.bleepingcomputer.com"),
    ("SecurityWeek", "News", "en", "https://www.securityweek.com/feed/", "www.securityweek.com"),
    ("The Record", "News", "en", "https://therecord.media/feed", "therecord.media"),
    ("Krebs on Security", "News", "en", "https://krebsonsecurity.com/feed/", "krebsonsecurity.com"),
    ("Infosecurity Magazine", "News", "en", "https://www.infosecurity-magazine.com/rss/news/", "www.infosecurity-magazine.com"),
    ("Help Net Security", "News", "en", "https://www.helpnetsecurity.com/feed/", "www.helpnetsecurity.com"),
    ("heise Security", "News", "de", "https://www.heise.de/security/feed.xml", "www.heise.de"),
    ("Cisco Talos", "Research", "en", "https://blog.talosintelligence.com/rss/", "blog.talosintelligence.com"),
    ("Unit 42", "Research", "en", "https://unit42.paloaltonetworks.com/feed/", "unit42.paloaltonetworks.com"),
    ("Microsoft Security", "Research", "en", "https://www.microsoft.com/en-us/security/blog/feed/", "www.microsoft.com"),
    ("Google Threat Intelligence", "Research", "en", "https://cloudblog.withgoogle.com/topics/threat-intelligence/rss/", "cloud.google.com"),
    ("Check Point Research", "Research", "en", "https://research.checkpoint.com/feed/", "research.checkpoint.com"),
    ("SentinelLabs", "Research", "en", "https://www.sentinelone.com/labs/feed/", "www.sentinelone.com"),
    ("SANS Storm Center", "Research", "en", "https://isc.sans.edu/rssfeed.xml", "isc.sans.edu"),
    ("The DFIR Report", "Research", "en", "https://thedfirreport.com/feed/", "thedfirreport.com"),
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


# A headline is in every category whose words its title or summary contains.
# The briefing uses the first category. To change the sector or region, edit
# these lists and FOCUS in site/index.html.
CATEGORIES = {
    "Finance and banking": (r"\b(?:[Bb]anks?|[Bb]anking|[Bb]ankers?|[Ff]inancial (?!motiv)|[Ff]inance|[Ff]intechs?|"
                            r"[Pp]ayments?|[Ii]nsur(?:ers?|ance)|[Cc]redit unions?|[Ss]tock exchanges?|[Cc]ard [Dd]ata|"
                            r"[Cc]redit [Cc]ards?|ATMs?|SWIFT|DORA|[Cc]rypto(?:currency)? (?:exchange|wallet|theft)\w*|"
                            r"Banken|Finanz\w*|Zahlung\w*|Versicherung\w*|Sparkasse\w*)\b"),
    "Ransomware": r"(?i)ransom|extort|\bLockBit|\bAkira\b|\bQilin\b|erpress|leak site|ran\u00e7on",
    "Breaches and incidents": (r"(?i)breach|data (?:leak|theft)|stolen data|(?:stole|steal|stolen|expos|leak)\w* .{0,40}"
                               r"(?:data|records|customers|credentials|information)|\bhacked\b|cyber[- ]?attack|"
                               r"security incident|Datenleck|Datenklau|Cyberangriff|Sicherheitsvorfall"),
    "Vulnerabilities": (r"(?i)vulnerab|CVE-\d|zero.?day|\bflaws?\b|\bbugs?\b|\bpatch|exploit|Schwachstelle|"
                        r"Sicherheitsl\u00fccke|\bL\u00fccken?\b|security update|\bRCE\b|vuln\u00e9rab"),
    "Threat groups and malware": (r"(?i)\bAPT-?\d+|threat (?:actor|group)|campaign|espionage|state-(?:sponsored|backed|linked)|"
                                  r"North Korea|\bLazarus\b|Scattered Spider|ShinyHunters|\bStorm-\d|\bUNC\d|botnet|"
                                  r"malware|backdoor|trojan|stealer"),
    "Phishing and fraud": (r"(?i)phish|\bscam|fraud|social engineering|ClickFix|smishing|vishing|deepfake|impersonat|"
                           r"skimm|Betrug"),
    "Law and regulation": (r"(?i)regulat|\blaws?\b(?! firm)|\bNIS ?2|Cyber Resilience Act|\bGDPR\b|DSGVO|sanctions|"
                           r"sanctioned|arrest|indict|sentenced|\bcourt\b|\bpolice\b|Europol|Interpol|\bfine[sd]\b|"
                           r"lawsuit|legislation"),
}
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


def read_time(text):
    """Read an RSS or ISO date as UTC. Returns None if it can't be read."""
    text = text.replace("CEST", "+0200").replace("CET", "+0100")
    try:
        time = parsedate_to_datetime(text)
    except ValueError:
        try:
            time = dt.datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError:
            return None
    if time.tzinfo is None:
        time = time.replace(tzinfo=dt.timezone.utc)
    return time.astimezone(dt.timezone.utc)


COMMON = set("""about after against attack attacks attacker attackers breach breached critical customers cyber cyberattack
data during exploit exploited exploits exploiting flaw flaws from hack hacked hackers have into malware million more
multiple over patch patches ransomware security some stolen steal than that their them these they this users using
vulnerabilities vulnerability warns were what when which while with your zero-day access code hacking incident
microsoft google cisco adds known catalog report threat intelligence news other weekly active exploitation agentic
offensive monday tuesday wednesday thursday friday january february march april june july august september october
november december 2025 2026 2027""".split())


def join_stories(news):
    """Give headlines from different sources the same story number if they share enough words."""
    leads = []
    for i, item in enumerate(news):
        item["story"] = i
        if item["source"] in ("CERT-Bund", "CISA"):
            continue  # their formulaic titles look alike
        words = {w for w in re.findall(r"[\w-]{4,}", item["title"].lower()) if w not in COMMON}
        time = dt.datetime.fromisoformat(item["time"])
        for lead, lead_words, lead_time, used in leads:
            shared = len(words & lead_words)
            if (item["source"] not in used and abs(lead_time - time).days < 5
                    and shared >= 2 and shared >= 0.4 * min(len(words), len(lead_words))):
                item["story"] = lead
                used.add(item["source"])
                break
        else:
            leads.append((i, words, time, {item["source"]}))


def read_feed(feed):
    name, _, _, url, hosts = feed
    oldest = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=NEWS_DAYS)
    raw = fetch(url)
    if b"<!DOCTYPE" in raw or b"<!ENTITY" in raw:
        raise ValueError("feed declares XML entities")
    items = []
    for it in ET.fromstring(raw).iter():
        if it.tag.split("}")[-1] not in ("item", "entry"):
            continue
        part = {}
        for c in it:  # RSS and Atom use the same few names
            key = {"updated": "pubDate", "summary": "description"}.get(c.tag.split("}")[-1], c.tag.split("}")[-1])
            part.setdefault(key, (c.text or "").strip() or c.get("href", ""))
        link = part.get("link", "")
        title = re.sub(r"\s+", " ", html.unescape(part.get("title", ""))).strip()
        address = urllib.parse.urlsplit(link)
        if not title or title.startswith("ISC Stormcast") or address.scheme != "https" or address.netloc not in hosts.split():
            continue
        time = read_time(part.get("pubDate", ""))
        if not time or time < oldest:
            continue
        item = {"title": title, "url": link, "source": name, "time": time.isoformat(timespec="minutes")}
        words = title + " " + re.sub(r"<[^>]+>", " ", html.unescape(part.get("description", "")))[:600]
        item["cats"] = [i for i, rx in enumerate(CATEGORIES.values()) if re.search(rx, words)]
        item["head"] = bool(re.search(CATEGORIES["Finance and banking"], title))
        item["region"] = bool(re.search(NEWS_REGION, words))
        if name == "CERT-Bund":
            item["severity"] = SEVERITY.get(part.get("category"))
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
    join_stories(news)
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
           "failed": sorted(set(failed)), "cats": list(CATEGORIES),
           "sources": list({f[0]: {"name": f[0], "group": f[1], "lang": f[2]} for f in FEEDS}.values()), "news": news, "flaws": flaws, "groups": groups, "tech": tech}
    (pathlib.Path(__file__).parent / "site" / "data.json").write_text(
        json.dumps(out, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    print(len(news), "headlines,", len(scores), "scores,", len(flaws), "flaws,", len(groups), "groups,", len(tech), "techniques")


if __name__ == "__main__":
    main()
