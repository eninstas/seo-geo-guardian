"""SEO/GEO Guardian: bounded, read-only site audit and release checks."""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import mimetypes
import re
import socket
import time
import urllib.error
import urllib.parse as up
import urllib.request as ur
from collections import Counter, defaultdict, deque
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path
from urllib.robotparser import RobotFileParser
from xml.etree import ElementTree as ET

VERSION = "0.1.0"
STATE_VERSION = 1
UA = "SEO-GEO-Guardian/0.1"
BOTS = ("Googlebot", "bingbot", "YandexBot", "OAI-SearchBot", "GPTBot",
        "ChatGPT-User", "ClaudeBot", "Claude-SearchBot", "PerplexityBot")
MAX_BODY = 4_000_000
MAX_SITEMAPS = 50
MAX_URLS = 100_000


def utc():
    return datetime.now(timezone.utc).isoformat()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def norm(text):
    return " ".join(text.split())


def clean_url(value, base=None):
    """Only HTTP(S), no credentials or fragments; preserve query semantics."""
    u = up.urlsplit(up.urljoin(base, value) if base else value)
    if u.scheme not in ("http", "https") or not u.hostname or u.username or u.password:
        raise ValueError("invalid HTTP(S) URL")
    # Explicit port validation, reject encoded controls and ambiguous host spellings.
    _ = u.port
    if any(ord(c) < 33 or c in "\\\\" for c in u.netloc) or "%" in u.netloc:
        raise ValueError("invalid authority")
    return up.urlunsplit((u.scheme.lower(), u.netloc.lower(), u.path or "/", u.query, ""))


def origin(url):
    u = up.urlsplit(url)
    return u.scheme, u.hostname, u.port or (443 if u.scheme == "https" else 80)


def same_origin(url, base):
    try:
        return origin(clean_url(url)) == origin(clean_url(base))
    except (ValueError, TypeError):
        return False


def safe_public_host(url):
    """CLI only, not a server-side security boundary. Do not audit arbitrary untrusted hosts."""
    u = up.urlsplit(url)
    addresses = socket.getaddrinfo(u.hostname, u.port or 443, type=socket.SOCK_STREAM)
    if not addresses:
        raise ValueError("host did not resolve")
    for addr in addresses:
        ip = ipaddress.ip_address(addr[4][0].split("%")[0])
        if not ip.is_global or ip.is_multicast:
            raise ValueError("non-public or multicast network address refused")


def issue(code, severity, detail=""):
    return {"code": code, "severity": severity, "detail": str(detail)[:400]}


def atomic_json(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    tmp.replace(path)


class PageParser(HTMLParser):
    def __init__(self, url):
        super().__init__(convert_charrefs=True)
        self.url = url
        self.titles, self.descriptions, self.headings, self.canonicals = [], [], [], []
        self.robots, self.images, self.schemas = [], [], []
        self.links, self.anchors, self.anchor_refs, self.duplicate_ids = set(), set(), set(), set()
        self.semantic = Counter()
        self.capture, self.buffer, self.main_depth, self.skip = None, [], 0, 0
        self.visible = []
        self.base_href = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag in ("script", "style", "noscript"):
            self.skip += 1
        if tag in ("main", "article", "nav", "section", "header", "footer", "table"):
            self.semantic[tag] += 1
        if tag == "main":
            self.main_depth += 1
        if tag == "base" and a.get("href") and self.base_href is None:
            self.base_href = a["href"]
        if a.get("id"):
            ident = a["id"]
            if ident in self.anchors:
                self.duplicate_ids.add(ident)
            self.anchors.add(ident)
        if tag in ("title", "h1", "h2", "h3", "h4", "h5", "h6") or (
            tag == "script" and (a.get("type") or "").lower() == "application/ld+json"
        ):
            self.capture, self.buffer = tag, []
        if tag == "meta":
            n = (a.get("name") or "").lower()
            if n == "description":
                self.descriptions.append(norm(a.get("content") or ""))
            if n in ("robots", "googlebot", "bingbot", "yandex"):
                self.robots.append((n, a.get("content") or ""))
        if tag == "link" and "canonical" in (a.get("rel") or "").lower().split():
            self.canonicals.append(a.get("href") or "")
        if tag == "a" and a.get("href"):
            self.links.add(a["href"])
        if tag == "img":
            self.images.append({k: a.get(k) for k in ("src", "alt", "width", "height", "style", "role")})

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        if tag not in ("area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr"):
            self.handle_endtag(tag)

    def handle_endtag(self, tag):
        if tag == self.capture:
            value = "".join(self.buffer)
            if tag == "title":
                self.titles.append(norm(value))
            elif tag == "script":
                try:
                    self.schemas.append((True, json.loads(value)))
                except (ValueError, TypeError):
                    self.schemas.append((False, None))
            else:
                self.headings.append((tag, norm(value)))
            self.capture = None
        if tag == "main":
            self.main_depth = max(0, self.main_depth - 1)
        if tag in ("script", "style", "noscript"):
            self.skip = max(0, self.skip - 1)

    def handle_data(self, data):
        if self.capture:
            self.buffer.append(data)
        if self.main_depth and not self.skip:
            self.visible.append(data)


def objects(value):
    if isinstance(value, dict):
        yield value
        for key, child in value.items():
            if key != "@context":
                yield from objects(child)
    elif isinstance(value, list):
        for child in value:
            yield from objects(child)


def inspect_page(url, body, status=200, headers=None, final=None):
    headers = headers or {}
    final = final or url
    p = PageParser(url)
    p.feed(body.decode("utf-8", "replace"))
    p.close()
    findings = []
    add = lambda code, level, detail="": findings.append(issue(code, level, detail))
    if status != 200:
        add("http_status", "P0", status)
    if final != url:
        add("redirect", "P0", final)
    if "text/html" not in headers.get("content-type", "text/html").lower() and "application/xhtml+xml" not in headers.get("content-type", "").lower():
        add("not_html", "P0", headers.get("content-type", ""))
    base = url
    if p.base_href:
        try:
            candidate = clean_url(p.base_href, url)
            if same_origin(candidate, url):
                base = candidate
            else:
                add("external_base_href", "P1")
        except ValueError:
            add("invalid_base_href", "P1")
    try:
        c = [clean_url(v, base) for v in p.canonicals if v]
    except ValueError:
        c = []
    if len(c) != 1 or len(p.canonicals) != 1 or c[0] != url:
        add("canonical_mismatch", "P0", p.canonicals)
    directives = " ".join(v for _, v in p.robots) + " " + headers.get("x-robots-tag", "")
    if re.search(r"\b(noindex|none)\b", directives, re.I):
        add("index_block", "P0", directives)
    if re.search(r"\b(nofollow|none)\b", directives, re.I):
        add("follow_block", "P1", directives)
    h1 = [v for k, v in p.headings if k == "h1"]
    for name, value in (("title", p.titles), ("description", p.descriptions), ("h1", h1)):
        if len(value) != 1 or not value[0]:
            add(name + "_missing_or_multiple", "P1", value)
    if not p.semantic["main"]:
        add("main_missing", "P2")
    if p.duplicate_ids:
        add("duplicate_id", "P1", sorted(p.duplicate_ids))
    internal_links, asset_urls, references = set(), set(), set()
    for href in p.links:
        try:
            target = clean_url(href, base)
            if same_origin(target, url):
                internal_links.add(target)
                fragment = up.unquote(up.urlsplit(up.urljoin(base, href)).fragment)
                if fragment:
                    references.add((target, fragment))
        except ValueError:
            pass  # mailto, tel, javascript, etc. are not HTTP references.
    for image in p.images:
        source = image["src"]
        if not source:
            add("image_src_missing", "P1")
        else:
            try:
                target = clean_url(source, base)
                if same_origin(target, url):
                    asset_urls.add(target)
            except ValueError:
                if not source.startswith("data:"):
                    add("image_url_invalid", "P1", source)
        if image["alt"] is None:
            add("image_alt_missing", "P1", source)
        if not all(re.fullmatch(r"[1-9]\d*", str(image[k] or "")) for k in ("width", "height")):
            if not re.search(r"aspect-ratio:\s*(?:auto\s+)?[1-9]\d*\s*/\s*[1-9]\d*", image["style"] or ""):
                add("image_dimensions_missing", "P2", source)
    for target, fragment in sorted(references):
        if target == url and fragment not in p.anchors:
            add("local_anchor_missing", "P1", fragment)
    schema_types = set()
    if not p.schemas:
        add("jsonld_absent", "P2")
    for valid, doc in p.schemas:
        if not valid or not isinstance(doc, (dict, list)):
            add("jsonld_invalid", "P1")
            continue
        for obj in objects(doc):
            kind = obj.get("@type", [])
            schema_types.update([kind] if isinstance(kind, str) else [x for x in kind if isinstance(x, str)] if isinstance(kind, list) else [])
            for k in ("datePublished", "dateModified"):
                if k in obj:
                    try:
                        date = datetime.fromisoformat(str(obj[k]).replace("Z", "+00:00"))
                        if date.date() > datetime.now(timezone.utc).date():
                            add("jsonld_future_date", "P1", k)
                    except (ValueError, TypeError):
                        add("jsonld_date_invalid", "P1", k)
            main_entity = obj.get("mainEntityOfPage")
            if isinstance(main_entity, dict):
                main_entity = main_entity.get("@id")
            if isinstance(main_entity, str):
                try:
                    if clean_url(main_entity, base) != url:
                        add("jsonld_main_entity_mismatch", "P1", main_entity)
                except ValueError:
                    add("jsonld_main_entity_invalid", "P1")
            if isinstance(obj.get("headline"), str) and h1 and norm(obj["headline"]) != h1[0]:
                add("jsonld_headline_mismatch", "P2", obj["headline"])
            if obj.get("@type") == "BreadcrumbList":
                elements = obj.get("itemListElement", [])
                if not isinstance(elements, list) or any(
                    not isinstance(x, dict) or x.get("position") != i + 1 for i, x in enumerate(elements)
                ):
                    add("jsonld_breadcrumb_positions", "P1")
    return {
        "url": url, "http": status, "final": final, "checked_at": utc(),
        "sha256": sha(body), "semantic_hash": sha(norm(" ".join(p.visible)).encode()),
        "titles": p.titles, "description": p.descriptions, "h1": h1,
        "canonical": c, "robots": p.robots, "x_robots_tag": headers.get("x-robots-tag"),
        "links": sorted(internal_links), "asset_urls": sorted(asset_urls),
        "images": p.images, "anchors": sorted(p.anchors), "anchor_refs": sorted(references),
        "schema_types": sorted(schema_types), "semantic": dict(p.semantic),
        "issues": findings, "etag": headers.get("etag"), "last_modified": headers.get("last-modified")
    }


def fingerprint(row):
    fields = ("titles", "description", "h1", "canonical", "semantic_hash", "links",
              "images", "schema_types", "anchors", "robots", "x_robots_tag")
    return sha(json.dumps({k: row.get(k) for k in fields}, sort_keys=True,
                          ensure_ascii=False, separators=(",", ":")).encode())


class NoRedirect(ur.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class LiveTransport:
    def __init__(self, site, delay, timeout=12):
        self.site, self.delay, self.timeout = site, delay, timeout
        self.last = 0.0
        self.opener = ur.build_opener(ur.ProxyHandler({}), NoRedirect())

    def request(self, url, *, limit=MAX_BODY, method="GET", conditional=None, prefix=False):
        if not same_origin(url, self.site):
            raise ValueError("cross-origin request refused")
        safe_public_host(url)
        wait = self.delay - (time.monotonic() - self.last)
        if wait > 0:
            time.sleep(wait)
        self.last = time.monotonic()
        heads = {"User-Agent": UA, "Accept-Encoding": "identity"}
        if conditional:
            if conditional.get("etag"):
                heads["If-None-Match"] = conditional["etag"]
            if conditional.get("last_modified"):
                heads["If-Modified-Since"] = conditional["last_modified"]
        req = ur.Request(url, headers=heads, method=method)
        try:
            with self.opener.open(req, timeout=self.timeout) as resp:
                data = resp.read(limit if prefix else limit + 1)
                status, headers = resp.status, {k.lower(): v for k, v in resp.headers.items()}
        except urllib.error.HTTPError as error:
            status = error.code
            headers = {k.lower(): v for k, v in error.headers.items()}
            data = error.read(min(limit, 4096))
        if len(data) > limit:
            raise ValueError("response exceeds configured byte cap")
        final = clean_url(headers["location"], url) if 300 <= status < 400 and headers.get("location") else url
        return data, status, headers, final


class OfflineTransport:
    """Map URL paths to static build files, without escaping the supplied directory."""
    def __init__(self, site, root):
        self.site, self.root = site, root.resolve()
        if not self.root.is_dir():
            raise ValueError("offline root must be a directory")

    def request(self, url, *, limit=MAX_BODY, method="GET", conditional=None, prefix=False):
        if not same_origin(url, self.site):
            raise ValueError("cross-origin offline request refused")
        path = up.unquote(up.urlsplit(url).path)
        segments = path.split("/")
        if any(x in (".", "..") or "\\" in x or ":" in x or "\x00" in x for x in segments):
            raise ValueError("unsafe offline path")
        f = self.root.joinpath(*[x for x in segments if x])
        if f.is_dir():
            f = f / "index.html"
        f = f.resolve()
        if not f.is_relative_to(self.root):
            raise ValueError("offline path escapes root")
        if not f.is_file():
            return b"", 404, {"content-type": "text/plain"}, url
        size = f.stat().st_size
        if method != "HEAD" and not prefix and size > limit:
            raise ValueError("offline file exceeds byte cap")
        with f.open("rb") as stream:
            body = b"" if method == "HEAD" else stream.read(limit if prefix else limit + 1)
        return body, 200, {"content-type": mimetypes.guess_type(f.name)[0] or "application/octet-stream"}, url


def sitemap_urls(transport, sitemap_url, max_sitemaps=MAX_SITEMAPS):
    pending, visited, urls, seen = [sitemap_url], set(), [], set()
    while pending:
        url = pending.pop()
        if url in visited:
            raise ValueError("duplicate or cyclic sitemap index")
        visited.add(url)
        if len(visited) > max_sitemaps:
            raise ValueError("sitemap count cap exceeded")
        if not same_origin(url, transport.site):
            raise ValueError("cross-origin sitemap refused")
        body, status, _, _ = transport.request(url)
        if status != 200:
            raise ValueError("sitemap HTTP status " + str(status))
        if re.search(br"<!\s*(?:DOCTYPE|ENTITY)\b", body, re.I):
            raise ValueError("DTD or entity declarations prohibited")
        root = ET.fromstring(body)
        tag = root.tag.split("}")[-1]
        if tag == "sitemapindex":
            locs = [x.text.strip() for x in root.findall("./{*}sitemap/{*}loc") if x.text]
            pending.extend(reversed(locs))
        elif tag == "urlset":
            for loc in root.findall("./{*}url/{*}loc"):
                if not loc.text:
                    raise ValueError("empty sitemap loc")
                raw = loc.text.strip()
                u = clean_url(raw)
                if raw != u or not same_origin(u, transport.site) or up.urlsplit(raw).fragment or u in seen:
                    raise ValueError("invalid, duplicate or foreign sitemap URL: " + raw[:180])
                urls.append(u)
                seen.add(u)
                if len(urls) > MAX_URLS:
                    raise ValueError("sitemap URL cap exceeded")
        else:
            raise ValueError("unsupported sitemap XML root")
    if not urls:
        raise ValueError("sitemap contains no URLs")
    return urls


def check_page(transport, url, old=None, conditional=False):
    try:
        body, status, headers, final = transport.request(url, conditional=old if conditional else None)
        if status == 304 and old and old.get("sha256"):
            return dict(old, checked_at=utc(), not_modified=True)
        if status == 304:
            raise ValueError("304 without prior result")
        return inspect_page(url, body, status, headers, final)
    except Exception as e:
        return {"url": url, "http": 0, "checked_at": utc(),
                "issues": [issue("fetch_error", "P0", f"{type(e).__name__}: {e}")]}


def check_reference(transport, url, kind):
    try:
        _, status, headers, final = transport.request(url, method="HEAD", limit=1024)
        if status in (403, 405, 501):
            _, status, headers, final = transport.request(url, limit=1024, prefix=True)
        findings = []
        if not 200 <= status < 300:
            level = "P2" if 300 <= status < 400 else "P1"
            findings.append(issue(kind + "_redirect" if level == "P2" else kind + "_http", level, status))
        if kind == "image" and 200 <= status < 300 and not headers.get("content-type", "").lower().startswith("image/"):
            findings.append(issue("image_content_type", "P1", headers.get("content-type", "")))
        return {"url": url, "kind": kind, "http": status, "final": final, "issues": findings}
    except Exception as e:
        return {"url": url, "kind": kind, "http": 0, "issues": [issue(kind + "_fetch_error", "P1", str(e))]}


def summarize(rows, urls):
    scope = set(urls)
    complete = all(u in rows and rows[u].get("http") == 200 and "links" in rows[u] for u in scope)
    duplicates = {}
    for key in ("titles", "description", "h1", "semantic_hash"):
        groups = defaultdict(list)
        for u, row in rows.items():
            value = row.get(key)
            if isinstance(value, list):
                value = value[0] if len(value) == 1 else ""
            if value:
                groups[norm(value).casefold()].append(u)
        duplicates[key] = sorted((sorted(g) for g in groups.values() if len(g) > 1))
    incoming = Counter(v for row in rows.values() for v in row.get("links", []) if v in scope)
    missing = []
    for u, row in rows.items():
        for target, anchor in row.get("anchor_refs", []):
            if target != u and "anchors" in rows.get(target, {}) and anchor not in rows[target]["anchors"]:
                missing.append({"from": u, "to": target, "anchor": anchor})
    root = next((u for u in urls if up.urlsplit(u).path == "/" and not up.urlsplit(u).query), None)
    unreachable, depth = None, None
    if complete and root:
        dist, pending = {root: 0}, deque([root])
        while pending:
            u = pending.popleft()
            for v in rows[u]["links"]:
                if v in scope and v not in dist:
                    dist[v] = dist[u] + 1
                    pending.append(v)
        depth, unreachable = dict(Counter(dist.values())), sorted(scope - dist.keys())
    return {"scope_count": len(scope), "cached_count": len(rows), "full_graph": complete,
            "duplicates": duplicates, "crosspage_missing_anchors": missing,
            "linked_outside_sitemap": sorted({v for r in rows.values() for v in r.get("links", []) if v not in scope}),
            "unreachable": unreachable, "depth": depth,
            "orphan_candidates": sorted(u for u in scope if u != root and not incoming[u]) if complete else None}


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--site", required=True, help="HTTPS origin, e.g. https://example.com/")
    p.add_argument("--offline", type=Path, help="static site directory; no network")
    p.add_argument("--sitemap", help="absolute same-origin sitemap URL (default /sitemap.xml)")
    p.add_argument("--state", required=True, type=Path)
    p.add_argument("--report", required=True, type=Path)
    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument("--full", action="store_true")
    mode.add_argument("--sample", type=int)
    mode.add_argument("--changed", type=Path, help="JSON array of changed canonical URLs")
    p.add_argument("--max-pages", type=int, default=100)
    p.add_argument("--check-refs", action="store_true", help="also check same-origin referenced pages/images")
    p.add_argument("--max-refs", type=int, default=100)
    p.add_argument("--delay", type=float, default=0.5)
    p.add_argument("--conditional", action="store_true")
    p.add_argument("--gate", action="store_true", help="exit 2 for P0 or P1 findings in fresh checks")
    p.add_argument("--version", action="version", version=VERSION)
    a = p.parse_args(argv)
    try:
        site = clean_url(a.site)
        u = up.urlsplit(site)
        if u.scheme != "https" or u.path != "/" or u.query:
            raise ValueError("site must be an HTTPS origin with no path/query")
        if not (1 <= a.max_pages <= MAX_URLS and 1 <= a.max_refs <= MAX_URLS and a.delay >= .3):
            raise ValueError("invalid page/ref budget or delay (minimum 0.3 seconds)")
        if a.sample is not None and not 1 <= a.sample <= a.max_pages:
            raise ValueError("sample must be positive and within page cap")
        if a.state.resolve() == a.report.resolve() or a.report.with_suffix(".md").resolve() in (a.state.resolve(), a.report.resolve()):
            raise ValueError("state, report and Markdown report must be different paths")
        transport = OfflineTransport(site, a.offline) if a.offline else LiveTransport(site, a.delay)
        robots_body, robots_status, _, _ = transport.request(up.urljoin(site, "/robots.txt"))
        if robots_status not in (200, 404):
            raise ValueError("robots.txt unavailable: HTTP " + str(robots_status))
        robots = RobotFileParser()
        robots.parse(robots_body.decode("utf-8", "replace").splitlines() if robots_status == 200 else ["User-agent: *", "Disallow:"])
        urls = sitemap_urls(transport, clean_url(a.sitemap, site) if a.sitemap else up.urljoin(site, "/sitemap.xml"))
        scope = set(urls)
        previous = {}
        if a.state.exists():
            state = json.loads(a.state.read_text(encoding="utf-8"))
            if state.get("version") != STATE_VERSION or state.get("site") != site or state.get("mode") != ("offline" if a.offline else "live"):
                raise ValueError("state belongs to another site, source mode or version")
            previous = state["rows"]
            if not isinstance(previous, dict) or any(not same_origin(k, site) for k in previous):
                raise ValueError("invalid state scope")
        rows = {k: v for k, v in previous.items() if k in scope}
        deleted = set(previous) - scope
        if a.full:
            targets = urls
        elif a.sample is not None:
            targets = [urls[int(k * len(urls) / min(a.sample, len(urls)))] for k in range(min(a.sample, len(urls)))]
        else:
            changed = json.loads(a.changed.read_text(encoding="utf-8"))
            if not isinstance(changed, list) or any(not isinstance(x, str) or x != clean_url(x) or not same_origin(x, site) for x in changed):
                raise ValueError("changed must be exact same-origin canonical URL strings")
            if not previous:
                raise ValueError("incremental audit requires prior state; use --full first")
            targets = sorted((set(changed) | (scope - previous.keys())) & scope)
            deleted |= set(changed) - scope
        if len(targets) + len(deleted) > a.max_pages:
            raise ValueError("page budget exceeded; adjust explicit --max-pages")
        blocked = []
        for url in targets:
            if not robots.can_fetch(UA, url):
                blocked.append(url)
                rows[url] = {"url": url, "http": 0, "checked_at": utc(),
                             "issues": [issue("audit_bot_disallowed", "P0", url)]}
            else:
                rows[url] = check_page(transport, url, rows.get(url), a.conditional)
        deletion_checks = []
        for url in sorted(deleted):
            if robots.can_fetch(UA, url):
                result = check_reference(transport, url, "deleted")
                result["issues"] = [] if result["http"] in (404, 410) else [issue("deleted_url_still_reachable_or_unverified", "P0", result["http"])]
            else:
                result = {"url": url, "http": 0, "issues": [issue("deletion_not_verified_robots", "P0")]}
            deletion_checks.append(result)
        refs, ref_skipped = [], []
        if a.check_refs:
            unique_refs = {}
            for url in targets:
                for v in rows[url].get("links", []):
                    if v not in scope or v not in rows or not rows[v].get("http") == 200:
                        unique_refs[v] = "link"
                for v in rows[url].get("asset_urls", []):
                    unique_refs[v] = "image"
            if len(unique_refs) > a.max_refs:
                raise ValueError("reference budget exceeded; increase explicit --max-refs or narrow scan")
            for url, kind in sorted(unique_refs.items()):
                if robots.can_fetch(UA, url):
                    refs.append(check_reference(transport, url, kind))
                else:
                    ref_skipped.append({"url": url, "kind": kind, "reason": "robots disallowed"})
        aggregate = summarize(rows, urls)
        findings = [i for url in targets for i in rows[url].get("issues", [])]
        for x in refs + deletion_checks:
            findings.extend(x.get("issues", []))
        fresh_set = set(targets)
        anchor_gate = [x for x in aggregate["crosspage_missing_anchors"] if x["from"] in fresh_set or x["to"] in fresh_set]
        findings += [issue("crosspage_anchor_missing", "P1", x) for x in anchor_gate]
        fp = {k: fingerprint(v) for k, v in rows.items() if v.get("http") == 200}
        delta = sorted(k for k in fp if k not in previous or fp[k] != fingerprint(previous[k]))
        report = {"version": VERSION, "time": utc(), "site": site,
                  "scope_mode": "offline" if a.offline else "live",
                  **aggregate, "fresh_checks": len(targets), "fresh_urls": targets,
                  "updated_fingerprints": delta, "deleted_urls": sorted(deleted),
                  "deleted_checks": deletion_checks, "blocked_by_robots": blocked,
                  "reference_checks": refs, "reference_skipped": ref_skipped,
                  "reference_check_enabled": a.check_refs,
                  "bot_allowed_counts": {bot: sum(robots.can_fetch(bot, url) for url in urls) for bot in BOTS},
                  "severity_counts_fresh": dict(Counter(i["severity"] for i in findings)),
                  "issue_counts_fresh": dict(Counter(i["code"] for i in findings)),
                  "issues_by_url": {url: rows[url]["issues"] for url in targets if rows[url].get("issues")},
                  "stale_or_unscanned": len(scope) - len(rows),
                  "limitations": [
                      "No claim of search ranking, indexation, rich-result eligibility or AI citations.",
                      "Robots parser approximates provider-specific syntax. A missing robots.txt is reported as allow-all.",
                      "Only same-origin HTTP references; external resources, CSS URLs, srcset and JavaScript rendering are not crawled.",
                      "Optional reference checks are HTTP status and image MIME checks, not image decoding.",
                      "Cross-page anchors depend on cached target pages; duplicate/orphan candidates are diagnostics, not definitive findings.",
                      "Live CLI is intended for trusted, authorized websites, not as a multi-tenant web service."
                  ]}
        # Offline state is deliberately separated from live state.
        atomic_json(a.state, {"version": STATE_VERSION, "site": site,
                              "mode": "offline" if a.offline else "live", "rows": rows,
                              "fingerprints": fp})
        atomic_json(a.report, report)
        a.report.with_suffix(".md").write_text(
            "# SEO/GEO Guardian audit\n\n"
            + f"Scope: {len(scope)} | Fresh: {len(targets)} | Cached: {len(rows)}\n\n"
            + "\n".join(f"- {k}: {v}" for k, v in sorted(report["issue_counts_fresh"].items()))
            + "\n\n## Limitations\n" + "\n".join("- " + x for x in report["limitations"]) + "\n",
            encoding="utf-8")
        print(json.dumps({k: report[k] for k in ("scope_count", "fresh_checks", "cached_count", "severity_counts_fresh", "full_graph")}))
        return 2 if a.gate and any(i["severity"] in ("P0", "P1") for i in findings) else 0
    except (OSError, ValueError, TypeError, KeyError, ET.ParseError) as e:
        p.exit(1, "guardian: " + str(e) + "\n")


if __name__ == "__main__":
    raise SystemExit(main())
