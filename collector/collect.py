#!/usr/bin/env python3
"""Verzamelt openbare dreigingsinformatie en schrijft site/dreigingsbeeld.json en site/history.json.

Alleen standaardbibliotheek. Bevat geen organisatiespecifieke gegevens: filtering op
producten en de berekening van het dreigingsniveau gebeuren in de HTML bij de gebruiker.
"""
import csv
import email.utils
import html
import io
import json
import os
import re
import time
import urllib.parse
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone

OUT = os.path.join(os.path.dirname(__file__), "..", "site")
PAGES_URL = os.environ.get("PAGES_URL", "").rstrip("/")
UA = {"User-Agent": "Mozilla/5.0 (compatible; threat-feed-collector/1.0)"}
BROWSER = {"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36", "Accept": "application/rss+xml, application/xml;q=0.9, */*;q=0.8"}
NOW = datetime.now(timezone.utc)
STATUS = {}

FEEDS = {
    "security.nl": ["https://www.security.nl/rss/headlines.xml", "https://feeds.feedburner.com/securitynl"],
    "tweakers.net": ["https://tweakers.net/feed/mixed.xml", "https://tweakers.net/feeds/mixed.xml", "https://tweakers.net/feeds/nieuws.xml"],
    "techzine.nl": "https://www.techzine.nl/feed/",
    "computable.nl": ["https://www.computable.nl/rss", "https://www.computable.nl/rss.xml", "https://www.computable.nl/feed/"],
    "nos.nl": "https://feeds.nos.nl/nosnieuwstech",
    "ncsc.nl": "https://feeds.ncsc.nl/nieuws.rss",
    # DIVD: kwetsbare systemen in Nederland
    "csirt.divd.nl": "https://csirt.divd.nl/feed.xml",
    "bleepingcomputer.com": "https://www.bleepingcomputer.com/feed/",
}
# Dutch IT Channel weigert verzoeken vanaf GitHub (403); daarom via de RSS zoekfunctie van Google News, alleen deze site
GNEWS = {
    "dutchitchannel.nl": "site:dutchitchannel.nl (datalek OR hack OR gehackt OR cyberaanval OR cyberincident OR ransomware OR getroffen OR ddos)",
}
GDELT = {
    "soevereiniteit": '("CLOUD Act" OR soevereiniteit OR "digitale autonomie" OR "digitale soevereiniteit" OR exportbeperking OR exportcontrole OR "Amerikaanse sancties" OR "Europese cloud") sourcecountry:netherlands',
}


# ---------- hulpfuncties ----------
def get(url, timeout=30, raw=False, tries=2, headers=None):
    for n in range(tries):
        try:
            req = urllib.request.Request(url, headers=headers or UA)
            with urllib.request.urlopen(req, timeout=timeout) as r:
                data = r.read()
            return data if raw else data.decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            if e.code not in (429, 500, 502, 503, 504) or n == tries - 1:
                raise
        except (urllib.error.URLError, TimeoutError):
            if n == tries - 1:
                raise
        time.sleep(5)


def iso(d):
    return d.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if d else ""


def parse_date(s):
    s = (s or "").strip()
    if not s:
        return None
    try:
        return email.utils.parsedate_to_datetime(s)
    except Exception:
        pass
    m = re.match(r"^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z$", s)
    if m:
        return datetime(*map(int, m.groups()), tzinfo=timezone.utc)
    try:
        d = datetime.fromisoformat(s.replace("Z", "+00:00").replace(" ", "T"))
        return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
    except Exception:
        return None


def age_days(s):
    d = parse_date(s)
    return (NOW - d).total_seconds() / 86400 if d else 9999


def strip(s):
    s = re.sub(r"<[^>]+>", " ", s or "")
    return re.sub(r"[ \t]+", " ", html.unescape(s)).strip()


def run(name, fn, default):
    t = time.time()
    try:
        v = fn()
        STATUS[name] = {"ok": True, "n": len(v), "s": round(time.time() - t, 1)}
        ds = [str(i.get("date") or i.get("dateAdded") or "") for i in v if isinstance(i, dict)]
        ds = [d for d in ds if d and age_days(d) >= -1 and age_days(d) < 9000]   # geen datums in de toekomst of onleesbare datums
        if ds:
            STATUS[name]["nieuwste"] = max(ds)[:10]
        print(f"{name}: ok, {len(v)} items, {STATUS[name]['s']}s", flush=True)
        return v
    except Exception as e:  # noqa: BLE001
        STATUS[name] = {"ok": False, "err": f"{type(e).__name__}: {e}"[:200]}
        print(f"{name}: FOUT na {round(time.time() - t, 1)}s: {STATUS[name]['err']}", flush=True)
        return default


def bronbewaking():
    """Houdt per bron bij: mislukte runs op rij, laatste geslaagde run en de gebruikelijke opbrengst (mediaan).
    Zo valt op als een bron stilletjes uitvalt of opdroogt."""
    prev = {}
    if PAGES_URL:
        try:
            prev = json.loads(get(PAGES_URL + "/bronnen.json", timeout=20))
        except Exception:  # noqa: BLE001
            prev = {}
    now = NOW.strftime("%Y-%m-%dT%H:%M:%SZ")
    out = {}
    for name, st in STATUS.items():
        if name == "Zelftest":
            continue
        p = prev.get(name) or {}
        ns = list(p.get("ns") or [])
        if st.get("ok"):
            ns = (ns + [st.get("n", 0)])[-40:]
            rec = {"fails": 0, "ok": now, "ns": ns}
        else:
            rec = {"fails": int(p.get("fails") or 0) + 1, "ok": p.get("ok"), "ns": ns}
        out[name] = rec
        st["fails"] = rec["fails"]
        if rec["ok"]:
            st["laatstOk"] = rec["ok"]
        if len(ns) >= 5:
            st["norm"] = sorted(ns)[len(ns) // 2]
    with open(os.path.join(OUT, "bronnen.json"), "w", encoding="utf-8") as fh:
        json.dump(out, fh, separators=(",", ":"))


def zelftest():
    """Vaste voorbeelden voor de filters in dit script. Een fout hier betekent dat een aanpassing iets anders heeft stukgemaakt."""
    fout = []
    def chk(naam, got, exp):
        if got != exp:
            fout.append(f"{naam}: verwacht {exp}, kreeg {got}")
    sov = lambda t: bool(SOV_STRONG.search(t) or (SOV_T.search(t) and SOV_THREAT.search(t)))
    for t, exp in [
        ("Kabinet wil minder afhankelijk worden van Amerikaanse techbedrijven", True),
        ("CLOUD Act blijft risico voor Nederlandse data", True),
        ("Microsoft sluit ICC-aanklager af na sancties", True),
        ("Gemeenten vrezen kill switch in Amerikaanse software", True),
        ("Overheid zet koers naar meer digitale autonomie", False),
        ("UvA-onderzoekers kritisch op EU-voorstel digitale autonomie", False),
        ("Digitale autonomie vraagt meer precisie", False),
        ("Gemeenten zoeken Europese cloud als alternatief", False),
    ]:
        chk("soevereiniteit | " + t, sov(t), exp)
    for t, exp in [
        ("Havenbedrijf Rotterdam getroffen door cyberincident, data personeel ingezien", True),
        ("Hema waarschuwt klanten voor datalek bij externe leverancier", True),
        ("Kritiek lek in NGINX laat aanvallers code uitvoeren", True),
        ("Datashift benoemt nieuwe Country Director Nederland", False),
    ]:
        chk("archieffilter | " + t, bool(THREAT.search(t)), exp)
    d = NOW.strftime("%Y-%m-%dT%H:%M:%SZ")
    it = lambda t, dom: {"title": t, "desc": "", "link": "https://" + dom + "/" + str(abs(hash(t))), "domain": dom, "date": d}
    keys = lambda items: {o["key"].lower() for o in opkomend(items, [])}
    k = keys([it("PHP2Shell-lek actief misbruikt bij aanvallen", "security.nl"), it("Kritiek PHP2Shell lek treft webservers", "tweakers.net")])
    chk("opkomend | naam in twee bronnen", "php2shell" in k, True)
    k = keys([it("PHP2Shell-lek actief misbruikt bij aanvallen", "security.nl")])
    chk("opkomend | naam in één bron", "php2shell" in k, False)
    k = keys([it("Actief misbruik van kwetsbaarheid in Drupal core: update direct", "ncsc.nl")])
    chk("opkomend | NCSC bericht alleen is genoeg", any(x.startswith("ncsc:") for x in k), True)
    k = keys([it("Minister zegt dat PHP2Shell lek onder controle is", "security.nl"), it("Kamerleden willen debat over PHP2Shell lek", "nos.nl")])
    chk("opkomend | beschouwingen tellen niet", "php2shell" in k, False)
    k = keys([it("DigiD storing door lek bij leverancier", "security.nl"), it("Storing DigiD na hack verholpen", "nos.nl")])
    chk("opkomend | algemene namen (DigiD) tellen niet", "digid" in k, False)
    chk("google news | bronnaam achter de kop", re.sub(r"\s+[-–]\s+[^-–]{2,60}$", "", "FBI opnieuw getroffen door datalek - Dutch IT Channel").strip(), "FBI opnieuw getroffen door datalek")
    n = 18 - len(fout)
    for f in fout:
        print("  ZELFTEST FOUT:", f, flush=True)
    if fout:
        raise RuntimeError(f"{len(fout)} van 18 voorbeelden fout: " + " | ".join(fout))
    return [1] * n


def _nt(t):
    return re.sub(r"[^a-z0-9]+", "", (t or "").lower())[:60]


def _nl(u):
    return re.sub(r"[?#].*$", "", re.sub(r"^https?://(www\.)?", "", (u or "").lower())).rstrip("/")


def dedup(items, key=None):
    """Ontdubbelt op genormaliseerde titel én op link (zelfde artikel via RSS en GDELT)."""
    seen, out = set(), []
    for i in items:
        a, b = _nt(i.get("title")), _nl(i.get("link"))
        if (a and a in seen) or (b and b in seen):
            continue
        seen.update(x for x in (a, b) if x)
        out.append(i)
    return out


# ---------- bronnen ----------
def kev():
    try:
        data = json.loads(get("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"))
    except Exception:
        data = json.loads(get("https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json"))
    keep = ("cveID", "vendorProject", "product", "vulnerabilityName", "dateAdded", "dueDate",
            "knownRansomwareCampaignUse", "requiredAction", "shortDescription", "cwes")
    return [{k: v.get(k) for k in keep} for v in data["vulnerabilities"] if age_days(v["dateAdded"]) <= ARCH_DAYS]


def ncsc(days=30, limit=160):
    base = "https://advisories.ncsc.nl/csaf/v2/"
    rows = [r for r in csv.reader(io.StringIO(get(base + "changes.csv"))) if len(r) >= 2]
    from concurrent.futures import ThreadPoolExecutor
    files = [f for f, d in rows if age_days(d) <= days][:limit]

    def load(f):
        try:
            return json.loads(get(base + f, timeout=20))
        except Exception:
            return None
    with ThreadPoolExecutor(max_workers=8) as ex:
        docs = [d for d in ex.map(load, files) if d]
    out = []
    for doc in docs:
        notes = doc["document"].get("notes", [])
        note = lambda t: next((n.get("text", "") for n in notes if n.get("title") == t), "")  # noqa: E731
        names = []

        def walk(b):
            for x in b or []:
                if x.get("name") and x["name"] not in names:
                    names.append(x["name"])
                walk(x.get("branches"))
        walk(doc.get("product_tree", {}).get("branches"))
        tid = doc["document"]["tracking"]["id"]
        out.append({
            "id": tid, "title": doc["document"]["title"], "date": doc["document"]["tracking"].get("current_release_date"),
            "link": "https://advisories.ncsc.nl/advisory?id=" + urllib.parse.quote(tid),
            "kans": note("Kans"), "schade": note("Schade"), "feiten": note("Feiten"),
            "interp": note("Interpretaties"), "opl": note("Oplossingen"),
            "cwe": "; ".join(f'{n["title"]} {n.get("text", "")}' for n in notes if re.match(r"^CWE-", n.get("title", ""))),
            "cves": [v["cve"] for v in doc.get("vulnerabilities", []) if v.get("cve")], "names": names[:20],
        })
    return out


def datalekt(days=30, after_dt=None):
    base = "https://datalekt.nl/wp-json/wp/v2/"
    after = (after_dt or (NOW - timedelta(days=days))).strftime("%Y-%m-%dT%H:%M:%S")
    inc = []
    for page in range(1, 30):
        try:
            chunk = json.loads(get(base + f"incidents?per_page=100&page={page}&after={after}&_fields=id,date,link,title,content,meta,gebeurtenis,branche"))
        except urllib.error.HTTPError as e:
            if e.code == 400:   # voorbij de laatste pagina
                break
            raise
        inc += chunk
        if len(chunk) < 100:
            break
    tax = {}
    for t in ("gebeurtenis", "branche"):
        try:
            tax[t] = {x["id"]: strip(x["name"]) for x in json.loads(get(base + f"{t}?per_page=100&_fields=id,name"))}
        except Exception:
            tax[t] = {}
    out = []
    for x in inc:
        m = x.get("meta") or {}
        out.append({
            "dl": True, "title": strip(x["title"]["rendered"]), "link": x["link"], "date": x["date"], "domain": "datalekt.nl",
            "orgname": m.get("organisatie", ""), "inhoud": strip((x.get("content") or {}).get("rendered", ""))[:4000],
            "gebeurtenis": ", ".join(tax["gebeurtenis"].get(i, "") for i in x.get("gebeurtenis", []) if i in tax["gebeurtenis"]),
            "branche": ", ".join(tax["branche"].get(i, "") for i in x.get("branche", []) if i in tax["branche"]),
            "m": {k: m.get(k) for k in ("datum_incident", "bron_naam", "bron_url", "aantal_betrokkenen",
                                         "financiele_schade", "losgeld_gevraagd", "losgeld_betaald", "boetes")},
        })
    return out


def rss(url, domain):
    if isinstance(url, list):
        errs = []
        for u in url:
            try:
                return rss(u, domain)
            except Exception as e:  # noqa: BLE001
                errs.append(f"{u.split('/', 3)[-1]}: {type(e).__name__} {e}"[:90])
        raise RuntimeError(" | ".join(errs))
    body = get(url, raw=True, headers=BROWSER).lstrip(b"\xef\xbb\xbf \t\r\n")   # sommige feeds beginnen met witruimte of BOM
    root = ET.fromstring(body)
    out = []
    for it in root.iter():
        if it.tag.split("}")[-1] not in ("item", "entry"):
            continue
        d = {c.tag.split("}")[-1]: c for c in it}
        link = ""
        if "link" in d:
            link = (d["link"].text or d["link"].get("href") or "").strip()
        date = next((d[k].text for k in ("pubDate", "published", "updated", "date") if k in d and d[k].text), "")
        desc = next((d[k].text for k in ("description", "summary") if k in d and d[k].text), "")
        out.append({"title": strip(d["title"].text if "title" in d else ""), "link": link,
                    "date": iso(parse_date(date)), "desc": strip(desc)[:400], "domain": domain})
    return [i for i in out if age_days(i["date"]) <= 30]


SOV_SITES = ["ibestuur.nl", "binnenlandsbestuur.nl", "computable.nl", "agconnect.nl", "dutchitchannel.nl", "tweakers.net",
             "security.nl", "nos.nl", "rijksoverheid.nl", "tweedekamer.nl", "ncsc.nl", "aivd.nl", "digitaleoverheid.nl", "dnb.nl",
             "fd.nl", "nrc.nl", "volkskrant.nl", "trouw.nl", "nu.nl", "bnr.nl", "techzine.nl"]
# losse, eenvoudige zoekvragen: Google geeft bij één lange vraag te weinig terug
SOV_QUERIES = [
    '"digitale soevereiniteit"', '"digitale autonomie"', '"CLOUD Act"',
    'afhankelijkheid ("Amerikaanse cloud" OR "Amerikaanse techbedrijven" OR "Big Tech" OR Microsoft) overheid',
    '("kill switch" OR "Amerikaanse sancties" OR exportcontrole) (Microsoft OR cloud OR chips OR software)',
]
# de kop moet over dreiging gaan: een soevereiniteitsterm plus een dreigingsterm, of een sterk signaal op zich
SOV_T = re.compile(r"soeverein|autonomie|cloud act|amerikaans|microsoft|amazon|aws|azure|google|big tech|techgigant|techbedrijven|leverancier|"
                   r"trump|verenigde staten|\bvs\b|china|chinees|chinese|huawei|europese cloud", re.I)
SOV_THREAT = re.compile(r"afhankelijk|risico|dreig|afsluit|afgesloten|uitzetten|sanctie|uitval|storing|spionage|geopoliti|inmenging|"
                        r"toegang|inzage|exitstrategie|verbod|weggevallen|onbereikbaar|blokkade|blokkeer|geblokkeerd|chantage|machtsmiddel|"
                        r"kwetsbaar|bedreig|onveilig|gijzel|onafhankelijk|loskoppelen|kill.?switch", re.I)
SOV_STRONG = re.compile(r"cloud act|kill.?switch|exportcontrole|exportbeperking|amerikaanse sancties", re.I)


def gnews_sov(days=30):
    raw = []
    for n, q in enumerate(SOV_QUERIES):
        if n:
            time.sleep(2)
        url = "https://news.google.com/rss/search?q=" + urllib.parse.quote(f"{q} when:{days}d") + "&hl=nl&gl=NL&ceid=NL:nl"
        root = ET.fromstring(get(url, raw=True, headers=BROWSER).lstrip(b"\xef\xbb\xbf \t\r\n"))
        for it in root.iter("item"):
            src = it.find("source")
            dom = urllib.parse.urlparse(src.get("url", "")).netloc.replace("www.", "") if src is not None else "news.google.com"
            title = re.sub(r"\s+[-–]\s+[^-–]{2,60}$", "", (it.findtext("title") or "")).strip()
            naam = (src.text or "").strip() if src is not None else ""
            while naam and re.search(r"\s+[-–|]\s+" + re.escape(naam) + r"$", title, re.I):   # sommige koppen dragen de bronnaam twee keer
                title = re.sub(r"\s+[-–|]\s+" + re.escape(naam) + r"$", "", title, flags=re.I).strip()
            raw.append({"title": title, "link": it.findtext("link") or "", "date": iso(parse_date(it.findtext("pubDate") or "")),
                        "desc": "", "domain": dom})
    raw = dedup(raw)
    # Google houdt zich niet altijd aan site: en when:, dus hier zelf filteren
    out = [i for i in raw if any(i["domain"].endswith(d) for d in SOV_SITES) and age_days(i["date"]) <= days
           and (SOV_STRONG.search(i["title"]) or (SOV_T.search(i["title"]) and SOV_THREAT.search(i["title"])))]
    print(f"  soevereiniteit: {len(raw)} gevonden, {len(out)} over na filter", flush=True)
    for i in raw[:40]:
        print(f"    {'+' if i in out else '-'} [{i['domain']}] {i['title'][:100]}", flush=True)
    return out


def gnews(q, domain, days=14):
    url = "https://news.google.com/rss/search?q=" + urllib.parse.quote(f"{q} when:{days}d") + "&hl=nl&gl=NL&ceid=NL:nl"
    out = []
    for it in rss(url, domain):
        it["title"] = re.sub(r"\s+[-–]\s+[^-–]{2,60}$", "", it.get("title", "")).strip()   # Google zet " - Bronnaam" achter de kop
        out.append(it)
    return out


def gdelt(q, days=30):
    url = ("https://api.gdeltproject.org/api/v2/doc/doc?query=" + urllib.parse.quote(q)
           + f"&mode=artlist&maxrecords=150&sort=datedesc&format=json&timespan={days}d")
    t = ""
    for attempt in range(3):
        try:
            t = get(url, timeout=30, tries=1)
        except Exception as e:  # noqa: BLE001
            t = str(e)
        if t.strip().startswith("{"):
            arts = json.loads(t).get("articles", [])
            return [{"title": a.get("title", ""), "link": a.get("url"), "domain": a.get("domain", ""),
                     "date": iso(parse_date(a.get("seendate")))} for a in arts]
        time.sleep(30)
    raise RuntimeError(t.strip()[:120])


def nvd(days=7):
    end, start = NOW, NOW - timedelta(days=days)
    f = lambda d: d.strftime("%Y-%m-%dT%H:%M:%S.000")  # noqa: E731
    items, idx = [], 0
    while True:
        j = json.loads(get(f"https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=2000&startIndex={idx}"
                           f"&pubStartDate={f(start)}&pubEndDate={f(end)}", timeout=120))
        for v in j.get("vulnerabilities", []):
            c = v["cve"]
            m = c.get("metrics", {})
            scores = [x["cvssData"].get("baseScore", 0) for k in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30") for x in m.get(k, [])]
            score = max(scores) if scores else None
            if score is not None and score < 7:
                continue
            cpes = re.findall(r"cpe:2\.3:[^\"']+", json.dumps(c.get("configurations", [])))
            items.append({
                "id": c["id"], "date": c.get("published"), "score": score,
                "desc": next((d["value"] for d in c.get("descriptions", []) if d["lang"] == "en"), "")[:600],
                "cwe": " ".join(d["value"] for w in c.get("weaknesses", []) for d in w.get("description", [])),
                "names": " ".join(sorted({" ".join(x.split(":")[3:5]).replace("_", " ") for x in cpes})),
                "inKev": bool(c.get("cisaExploitAdd")),
            })
        idx += j.get("resultsPerPage", 0)
        if idx >= j.get("totalResults", 0) or not j.get("resultsPerPage"):
            break
        time.sleep(7)
    return items


def euvd(days=7):
    start = (NOW - timedelta(days=days)).strftime("%Y-%m-%d")
    raw = []
    for page in range(5):
        j = json.loads(get(f"https://euvdservices.enisa.europa.eu/api/search?fromScore=7&toScore=10&size=100&page={page}&fromDate={start}"))
        raw += j.get("items", [])
        if len(j.get("items", [])) < 100:
            break
    out = []
    for x in raw:
        cve = re.search(r"CVE-\d+-\d+", str(x.get("aliases", "")))
        names = re.findall(r'"name":\s*"([^"]+)"', json.dumps([x.get("enisaIdProduct"), x.get("enisaIdVendor")]))
        out.append({"id": cve.group(0) if cve else x.get("id"), "date": iso(parse_date(x.get("datePublished"))),
                    "score": x.get("baseScore"), "desc": (x.get("description") or "")[:600], "cwe": "",
                    "names": " ".join(names), "inKev": False})
    return out


CVELIST = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/"


def cve_record(cid):
    """Haalt één CVE record op uit de officiële CVE lijst (GitHub) en zet het om naar het eigen formaat."""
    y, n = cid.split("-")[1], cid.split("-")[2]
    j = json.loads(get(f"{CVELIST}cves/{y}/{n[:-3]}xxx/{cid}.json", timeout=20, tries=2))
    cna = j.get("containers", {}).get("cna", {})
    adp = j.get("containers", {}).get("adp", [])
    scores = []
    for c in [cna] + adp:
        for m in c.get("metrics", []):
            for k, v in m.items():
                if k.startswith("cvssV") and isinstance(v, dict) and v.get("baseScore") is not None:
                    scores.append(float(v["baseScore"]))
    cwes = " ".join(d.get("cweId") or d.get("description", "") for c in [cna] + adp
                    for pt in c.get("problemTypes", []) for d in pt.get("descriptions", []))
    names = " ".join(f'{a.get("vendor", "")} {a.get("product", "")}' for a in cna.get("affected", []))
    kev = any("kev" in json.dumps(c).lower() and "dateadded" in json.dumps(c).lower() for c in adp)
    return {"id": cid, "date": j.get("cveMetadata", {}).get("datePublished", ""), "score": max(scores) if scores else None,
            "desc": next((d["value"] for d in cna.get("descriptions", []) if d.get("lang", "").startswith("en")), "")[:600],
            "cwe": cwes, "names": names, "inKev": kev}


def cvelist(days=7):
    log = json.loads(get(CVELIST + "cves/deltaLog.json", timeout=120))
    ids = []
    for entry in log:
        if age_days(entry.get("fetchTime")) > days:
            continue
        for x in entry.get("new", []):
            if x.get("cveId") and x["cveId"] not in ids:
                ids.append(x["cveId"])
    from concurrent.futures import ThreadPoolExecutor

    def one(cid):
        try:
            return cve_record(cid)
        except Exception:
            return None
    with ThreadPoolExecutor(max_workers=16) as ex:
        recs = list(ex.map(one, ids[-1200:]))
    return [r for r in recs if r and (r["score"] is None or r["score"] >= 7)]


STOP = {"powershell", "sharepoint", "openai", "chatgpt", "github", "gitlab", "linkedin", "youtube", "whatsapp", "paypal",
        "tiktok", "javascript", "wordpress", "fortigate", "fortios", "fortimail", "fortisiem", "netscaler", "postgresql",
        "mysql", "macos", "iphone", "ipad", "android", "onedrive", "outlook", "teams", "microsoft", "windows", "deepseek",
        "openssl", "openssh", "bleepingcomputer", "cybernews", "techzine", "tweakers", "security", "nextcloud", "icloud",
        "airdrop", "bitlocker", "sonicwall", "crowdstrike", "cloudflare", "servicenow", "workday", "salesforce", "mastodon",
        "bluesky", "telegram", "signal", "zivver", "topdesk", "notubiz", "datalekt", "ransomware", "phishing", "malware",
        "digid", "mijnoverheid", "eherkenning", "ideal", "postnl", "youtube", "iprox", "openai", "nvidia", "amazon", "linux"}
THREAT = re.compile(r"lek|kwetsbaar|vulnerab|exploit|zero.day|aanval|attack|patch|cve-|hack|ransomware|offline|misbruik|flaw|bug|rce|incident|getroffen|gestolen|ingezien|ddos|phishing|breach", re.I)


REFLECT = re.compile(r"\bminister|staatssecretaris|kamerleden|kamervragen|tweede kamer|\bzegt\b|\bsays\b|verwacht|in de toekomst|toekomst|lessen|terugblik|evaluatie|opinie|column|achtergrond|podcast|interview|onderzoek naar|rapport|\bopinion\b|lessons|looking back", re.I)


def opkomend(items, ncsc_items, window=7):
    """Detecteert dreigingen die in korte tijd in meerdere onafhankelijke bronnen opduiken (CVE nummers en benamingen)."""
    groups = {}
    def add(key, kind, it):
        g = groups.setdefault(key.lower(), {"key": key, "kind": kind, "items": []})
        g["items"].append(it)
    for it in items:
        if age_days(it.get("date")) > window:
            continue
        text = f'{it.get("title", "")} {it.get("desc", "")}'
        if not THREAT.search(text) or REFLECT.search(it.get("title", "")):
            continue   # beschouwingen en uitspraken zijn geen bewijs dat een dreiging nog speelt
        for c in set(re.findall(r"CVE-\d{4}-\d{4,}", text, re.I)):
            add(c.upper(), "cve", it)
        for w in set(re.findall(r"\b[A-Za-z][A-Za-z0-9]*(?:[a-z][A-Z]|[A-Za-z]\d[A-Za-z])[A-Za-z0-9]*\b", text)):
            if len(w) >= 5 and w.lower() not in STOP and not re.match(r"^(i|e)[A-Z]", w):
                add(w, "naam", it)
        for w in set(re.findall(r"\b\w+(?:shell|bleed|jack|hammer|doom|storm|bomb)\b", text, re.I)):
            if w.lower() not in STOP:
                add(w, "naam", it)
        # protocol gevolgd door een naam, bijvoorbeeld "HTTP/2 Bomb" of "HTTP/2 Rapid Reset"
        for m in set(re.findall(r"\b((?:HTTP/[123]|TLS|SSH|DNS|SMB|RDP|BGP|QUIC)[\s-]+[A-Z][a-z]{2,}(?:\s+[A-Z][a-z]{2,})?)\b", text)):
            add(re.sub(r"[\s-]+", " ", m), "naam", it)
    # NCSC nieuwsberichten over dreigingen zijn op zichzelf een sterk signaal (vaak de openbare versie van een flash-report)
    for it in items:
        if it.get("domain") == "ncsc.nl" and age_days(it.get("date")) <= window and THREAT.search(it.get("title", "")):
            key = re.sub(r"\s*[-:–]\s*(update nu|patch nu|bereid je voor.*|patches beschikbaar.*)$", "", it["title"], flags=re.I).strip()
            add("NCSC: " + key[:80], "ncsc", it)
        elif it.get("domain") == "ccb.belgium.be" and age_days(it.get("date")) <= window and re.search(r"actively exploited|actief misbruik|exploitée activement", it.get("title", ""), re.I):
            add("NCSC: " + it["title"][:80], "ncsc", it)
    out = []
    for g in groups.values():
        doms = sorted({i.get("domain", "") for i in g["items"]})
        if len(doms) < 2 and not (g["kind"] == "ncsc" or "ncsc.nl" in doms):
            continue
        its = sorted(g["items"], key=lambda i: i.get("date", ""))
        cves = sorted({c.upper() for i in its for c in re.findall(r"CVE-\d{4}-\d{4,}", f'{i.get("title","")} {i.get("desc","")}', re.I)})
        if g["kind"] == "cve":
            cves = [g["key"]]
        ncsc_hit = [n["id"] for n in ncsc_items if g["key"].lower() in (n["title"] + " " + " ".join(n.get("cves", []))).lower()
                    or any(c in n.get("cves", []) for c in cves)]
        out.append({"key": g["key"], "kind": g["kind"], "ncscNieuws": "ncsc.nl" in doms, "bronnen": doms, "n": len(its), "eerste": its[0].get("date"),
                    "laatste": its[-1].get("date"), "cves": cves[:10], "ncsc": ncsc_hit[:5],
                    "berichten": [{k: i.get(k) for k in ("title", "link", "domain", "date")} for i in its[-12:]]})
    # samenvoegen: een CVE groep die volledig binnen een naamgroep valt verdwijnt
    names = [o for o in out if o["kind"] == "naam"]
    out = [o for o in out if not (o["kind"] == "cve" and any(o["key"] in n["cves"] for n in names))]
    return sorted(out, key=lambda o: (len(o["bronnen"]), o["n"]), reverse=True)[:12]


def epss(ids):
    out = {}
    ids = sorted(set(i for i in ids if i and i.startswith("CVE-")))
    for n in range(0, len(ids), 100):
        j = json.loads(get("https://api.first.org/data/v1/epss?cve=" + ",".join(ids[n:n + 100])))
        for d in j.get("data", []):
            out[d["cve"]] = {"epss": float(d["epss"]), "pct": float(d["percentile"])}
        time.sleep(1)
    return out


def ransomware():
    try:
        arr = json.loads(get("https://api.ransomware.live/v2/countryvictims/NL"))
        if isinstance(arr, dict):
            arr = arr.get("victims") or arr.get("data") or []
        out = [{"title": x.get("post_title") or x.get("victim") or "", "group": x.get("group_name") or x.get("group") or "",
                "date": iso(parse_date(x.get("discovered") or x.get("attackdate") or x.get("published"))),
                "sector": x.get("activity") or x.get("sector") or "", "link": x.get("post_url") or x.get("url") or "",
                "domain": "ransomware.live"} for x in arr]
    except Exception:
        out = [i for i in rss("https://www.ransomware.live/rss.xml", "ransomware.live")
               if re.search(r"netherlands|nederland|\.nl\b|🇳🇱", i["title"] + " " + i["desc"], re.I)]
    return [i for i in out if age_days(i["date"]) <= ARCH_DAYS]


# ---------- samenstellen ----------
GOVRE = re.compile(r"overheid|provincie|provinciale|gemeente|waterschap|hoogheemraadschap|rijkswaterstaat|ministerie|veiligheidsregio|omgevingsdienst|politie|defensie|uwv|belastingdienst", re.I)


def _gov(v):
    """Algemene telling voor de trend: incident bij een overheidsorganisatie (zelfde indeling als het dashboard, zonder organisatiespecifieke gegevens)."""
    return bool(GOVRE.search(f'{v.get("branche","")} {v.get("orgname","")} {v.get("title","")}'))


ARCH_DAYS = 460   # ongeveer 15 maanden: 90 dagen, de 90 dagen daarvoor en dezelfde periode een jaar eerder


def quarter_start(d, back=0):
    q = (d.month - 1) // 3 - back
    y = d.year + q // 4
    return datetime(y, (q % 4) * 3 + 1, 1, tzinfo=timezone.utc)


def merge(old, new, key):
    seen = {}
    for x in (old or []) + (new or []):
        k = key(x)
        if k:
            seen[k] = x
    return [x for x in seen.values() if age_days(x.get("date") or x.get("laatste")) <= ARCH_DAYS]


def archief(data):
    """Bouwt een archief op voor kwartaalanalyses (90 dagen). Bij de eerste run worden bronnen met eigen historie 185 dagen teruggevuld."""
    arch = {}
    if PAGES_URL:
        try:
            arch = json.loads(get(PAGES_URL + "/archief.json", timeout=60))
        except Exception:
            arch = {}
    arch.setdefault("sinds", iso(NOW))
    # datalekt: eenmalig 185 dagen terugvullen
    dl = data["datalekt"]
    if not arch.get("datalekt_terug"):
        try:
            dl = dl + datalekt(after_dt=NOW - timedelta(days=185))
            arch["datalekt_terug"] = iso(NOW)
        except Exception as e:  # noqa: BLE001
            STATUS["archief datalekt"] = {"ok": False, "err": str(e)[:200]}
    for x in dl:
        x["inhoud"] = (x.get("inhoud") or "")[:700]
    arch["datalekt"] = merge(arch.get("datalekt"), dl, lambda x: x.get("link"))
    # NCSC: terugvullen van ontbrekende adviezen binnen de bewaartermijn
    nc = data["ncsc"]
    if not arch.get("ncsc_terug"):
        try:
            nc = nc + ncsc(days=185, limit=900)
            arch["ncsc_terug"] = iso(NOW)
        except Exception as e:  # noqa: BLE001
            STATUS["archief NCSC"] = {"ok": False, "err": str(e)[:200]}
    slim = lambda x: {k: x.get(k) for k in ("id", "title", "date", "link", "kans", "schade", "cwe", "cves", "names", "opl")}  # noqa: E731
    arch["ncsc"] = merge(arch.get("ncsc"), [slim(x) for x in nc], lambda x: x.get("id"))
    for x in arch["ncsc"]:
        x["opl"] = (x.get("opl") or "")[:600]
    # nieuws en mediaberichten over incidenten
    pick = lambda x: {k: x.get(k) for k in ("title", "link", "domain", "date")}  # noqa: E731
    arch["nieuws"] = merge(arch.get("nieuws"), [pick(x) for x in data["nieuws"] if THREAT.search(x.get("title", ""))], lambda x: _nl(x.get("link")) or _nt(x.get("title")))
    arch["gdeltIncidenten"] = merge(arch.get("gdeltIncidenten"), [pick(x) for x in data["gdeltIncidenten"]], lambda x: _nl(x.get("link")) or _nt(x.get("title")))
    # lopende dreigingen: per naam bijhouden van eerste en laatste melding
    od = {o["key"].lower(): o for o in arch.get("opkomend", [])}
    for o in data["opkomend"]:
        k = o["key"].lower()
        prev = od.get(k, {})
        ber = {(_nl(b.get("link")) or _nt(b.get("title"))): b for b in prev.get("berichten", []) + o.get("berichten", [])}
        od[k] = {**o, "eerste": min(x for x in (prev.get("eerste"), o.get("eerste")) if x),
                 "laatste": max(x for x in (prev.get("laatste"), o.get("laatste")) if x),
                 "bronnen": sorted(set(prev.get("bronnen", [])) | set(o.get("bronnen", []))),
                 "n": max(prev.get("n", 0), o.get("n", 0)),
                 "cves": sorted(set(prev.get("cves", [])) | set(o.get("cves", []))),
                 "ncsc": sorted(set(prev.get("ncsc", [])) | set(o.get("ncsc", []))),
                 "berichten": sorted(ber.values(), key=lambda b: b.get("date") or "")[-8:]}
    arch["opkomend"] = [o for o in od.values() if age_days(o.get("laatste")) <= ARCH_DAYS]
    arch["bijgewerkt"] = iso(NOW)
    with open(os.path.join(OUT, "archief.json"), "w", encoding="utf-8") as fh:
        json.dump(arch, fh, ensure_ascii=False, separators=(",", ":"))
    return {k: len(v) for k, v in arch.items() if isinstance(v, list)}


def main():
    os.makedirs(OUT, exist_ok=True)
    data = {"generated": iso(NOW)}
    data["kev"] = run("KEV", kev, [])
    data["ncsc"] = run("NCSC advisories", ncsc, [])
    data["datalekt"] = run("datalekt", datalekt, [])
    data["ransomware"] = run("ransomware.live", ransomware, [])

    news = []
    for dom, url in FEEDS.items():
        news += run(f"RSS {dom}", lambda u=url, d=dom: rss(u, d), [])

    for dom, q in GNEWS.items():
        news += run(f"Google News {dom}", lambda q=q, d=dom: gnews(q, d), [])

    g = {}
    for i, (k, q) in enumerate(GDELT.items()):
        if i:
            time.sleep(30)
        g[k] = run(f"GDELT {k}", lambda q=q: gdelt(q), [])
    g.setdefault("incidenten", [])
    data["gdeltIncidenten"] = g["incidenten"]
    g["nieuws"], g["kwetsbaarheden"] = [], g["incidenten"]
    sov = run("Google News soevereiniteit", gnews_sov, [])
    data["soevereiniteit"] = dedup(sov + g["soevereiniteit"])
    data["nieuws"] = sorted(dedup(news + g["nieuws"] + g["kwetsbaarheden"]), key=lambda i: i["date"], reverse=True)

    cves = run("CVE lijst (cvelistV5)", cvelist, None)
    if not cves:
        cves = run("NVD", nvd, None)
    if cves is None:
        cves = run("EUVD", euvd, [])

    pool = data["nieuws"] + g["incidenten"]
    data["opkomend"] = run("Opkomende dreigingen", lambda: opkomend(pool, data["ncsc"]), [])
    # CVE's die in nieuws of opkomende dreigingen genoemd worden, gericht ophalen
    known = {v["id"] for v in cves}
    wanted = []
    for o in data["opkomend"]:
        wanted += o["cves"]
    for n in data["nieuws"][:300]:
        wanted += [c.upper() for c in re.findall(r"CVE-\d{4}-\d{4,}", f'{n.get("title","")} {n.get("desc","")}', re.I)]
    for cid in list(dict.fromkeys(wanted))[:40]:
        if cid in known:
            continue
        try:
            r = cve_record(cid)
            r["genoemd"] = True
            cves.append(r)
            known.add(cid)
        except Exception:
            pass
    data["nvd"] = cves

    scores = run("EPSS", lambda: epss([v["cveID"] for v in data["kev"] if age_days(v["dateAdded"]) <= 90]
                                      + [v["id"] for v in cves][:2000]), {})
    for v in data["kev"]:
        v["epss"] = scores.get(v["cveID"])
    for v in data["nvd"]:
        v["epss"] = scores.get(v["id"])
    byid = {v["id"]: v for v in data["nvd"]}
    for o in data["opkomend"]:
        o["cveinfo"] = [{k: byid[c].get(k) for k in ("id", "score", "desc", "names", "epss", "cwe")} for c in o["cves"] if c in byid]

    run("Archief", lambda: [archief(data)], [])
    try:
        bronbewaking()
    except Exception as e:  # noqa: BLE001
        print(f"bronbewaking: FOUT {e}", flush=True)
    run("Zelftest", zelftest, [])
    data["status"] = STATUS
    with open(os.path.join(OUT, "dreigingsbeeld.json"), "w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=False, separators=(",", ":"))

    # Historie: één regel per dag met algemene signalen (zonder organisatiespecifieke filtering)
    hist = []
    if PAGES_URL:
        try:
            hist = json.loads(get(PAGES_URL + "/history.json"))
        except Exception:
            hist = []
    today = NOW.strftime("%Y-%m-%d")
    row = {
        "date": today,
        "kev7": sum(1 for v in data["kev"] if age_days(v["dateAdded"]) <= 7),
        "ncscHoog": sum(1 for v in data["ncsc"] if "high" in (v["schade"] or "").lower() and age_days(v["date"]) <= 7),
        "cve9": sum(1 for v in cves if (v["score"] or 0) >= 9 and age_days(v["date"]) <= 7),
        "incidenten7": sum(1 for v in data["datalekt"] if age_days(v["date"]) <= 7),
        "overheid7": sum(1 for v in data["datalekt"] if age_days(v["date"]) <= 7 and _gov(v)),
        "provincie7": sum(1 for v in data["datalekt"] if age_days(v["date"]) <= 7 and re.search(r"provincie|provinciale", f'{v.get("orgname","")} {v.get("title","")}', re.I)),
        "bedrijven7": sum(1 for v in data["datalekt"] if age_days(v["date"]) <= 7 and not _gov(v)),
        "ransomwareNL7": sum(1 for v in data["ransomware"] if age_days(v["date"]) <= 7),
    }
    hist = [h for h in hist if h.get("date") != today] + [row]
    hist = sorted(hist, key=lambda h: h["date"])[-180:]
    with open(os.path.join(OUT, "history.json"), "w", encoding="utf-8") as fh:
        json.dump(hist, fh, separators=(",", ":"))

    with open(os.path.join(OUT, "index.html"), "w", encoding="utf-8") as fh:
        fh.write("<!doctype html><meta charset=utf-8><title>Dreigingsbeeld data</title>"
                 "<p>Openbare dreigingsdata, elk uur bijgewerkt: "
                 "<a href=dreigingsbeeld.json>dreigingsbeeld.json</a> · <a href=history.json>history.json</a></p>")
    print(json.dumps(STATUS, indent=1))


if __name__ == "__main__":
    main()
