"""
OSINT Recon V1.0.0
By Jv Perm
03-19-2000
"""

import argparse
import concurrent.futures as cf
import datetime as dt
import html
import json
import re
import socket
import ssl
import sys
import urllib.request
import urllib.error
import urllib.parse

UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124 Safari/537.36"

COMMON_PORTS = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
    110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios", 143: "imap",
    443: "https", 445: "smb", 465: "smtps", 587: "submission", 993: "imaps",
    995: "pop3s", 1433: "mssql", 1521: "oracle", 2082: "cpanel", 2083: "cpanel-ssl",
    2086: "whm", 2087: "whm-ssl", 3000: "node-dev", 3306: "mysql", 3389: "rdp",
    5432: "postgres", 5900: "vnc", 6379: "redis", 8000: "http-alt", 8080: "http-proxy",
    8443: "https-alt", 8888: "http-alt", 9200: "elasticsearch", 27017: "mongodb",
}

WORDLIST = [
    "www", "mail", "ftp", "webmail", "smtp", "pop", "ns1", "ns2", "dns", "mx",
    "admin", "portal", "api", "dev", "staging", "test", "beta", "app", "apps",
    "cdn", "static", "assets", "img", "images", "media", "vpn", "remote", "cloud",
    "shop", "store", "blog", "news", "support", "help", "docs", "wiki", "git",
    "gitlab", "jenkins", "ci", "db", "database", "sql", "mysql", "secure", "login",
    "dashboard", "panel", "cpanel", "webdisk", "autodiscover", "m", "mobile",
    "demo", "stage", "preprod", "prod", "internal", "intranet", "office", "exchange",
    "owa", "status", "monitor", "grafana", "kibana", "proxy", "gateway", "auth", "sso",
]

DOH = "https://dns.google/resolve"
DNS_TYPES = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA", "CAA"]

TECH_HEADERS = {
    "server": "Server",
    "x-powered-by": "X-Powered-By",
    "x-aspnet-version": "ASP.NET",
    "x-aspnetmvc-version": "ASP.NET MVC",
    "x-generator": "Generator",
    "via": "Via / proxy",
    "x-drupal-cache": "Drupal",
    "x-shopify-stage": "Shopify",
    "cf-ray": "Cloudflare",
    "x-vercel-id": "Vercel",
    "x-nf-request-id": "Netlify",
    "x-served-by": "Fastly/Varnish",
}

TECH_COOKIES = {
    "phpsessid": "PHP",
    "laravel_session": "Laravel",
    "jsessionid": "Java (JSP/Servlet)",
    "asp.net_sessionid": "ASP.NET",
    "wordpress_": "WordPress",
    "wp-settings": "WordPress",
    "_shopify_": "Shopify",
    "ci_session": "CodeIgniter",
    "django": "Django",
}

TECH_BODY = [
    (r"wp-content|wp-includes", "WordPress"),
    (r"/_next/|__NEXT_DATA__", "Next.js"),
    (r"window\.__NUXT__|/_nuxt/", "Nuxt.js"),
    (r"ng-version=", "Angular"),
    (r"data-reactroot|react(?:-dom)?(?:\.min)?\.js", "React"),
    (r"vue(?:\.min)?\.js|data-v-[0-9a-f]{8}", "Vue.js"),
    (r"cdn\.shopify\.com|Shopify\.theme", "Shopify"),
    (r"static\.parastorage\.com|wix\.com", "Wix"),
    (r"squarespace", "Squarespace"),
    (r"Drupal\.settings|/sites/default/files", "Drupal"),
    (r"/media/jui/|Joomla!", "Joomla"),
    (r"gatsby", "Gatsby"),
    (r"svelte", "Svelte"),
    (r"bootstrap(?:\.min)?\.css", "Bootstrap"),
    (r"tailwind", "Tailwind CSS"),
    (r"jquery(?:-[0-9.]+)?(?:\.min)?\.js", "jQuery"),
    (r"cloudflare", "Cloudflare"),
    (r"googletagmanager|gtag\(", "Google Tag Manager"),
    (r"www\.google-analytics\.com|ga\(", "Google Analytics"),
]


def doh(name, rtype, timeout):
    url = f"{DOH}?name={urllib.parse.quote(name)}&type={rtype}"
    req = urllib.request.Request(url, headers={"accept": "application/dns-json", "user-agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            data = json.loads(r.read().decode("utf-8", "replace"))
    except Exception:
        return []
    out = []
    for ans in data.get("Answer", []):
        d = (ans.get("data") or "").strip()
        if d:
            out.append(d.rstrip("."))
    return out


def gather_dns(domain, timeout):
    recs = {}
    with cf.ThreadPoolExecutor(max_workers=len(DNS_TYPES)) as ex:
        fut = {ex.submit(doh, domain, t, timeout): t for t in DNS_TYPES}
        for f in cf.as_completed(fut):
            vals = f.result()
            if vals:
                recs[fut[f]] = vals
    return recs


def crtsh_subs(domain, timeout):
    url = f"https://crt.sh/?q=%25.{urllib.parse.quote(domain)}&output=json"
    req = urllib.request.Request(url, headers={"user-agent": UA})
    subs = set()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            data = json.loads(r.read().decode("utf-8", "replace"))
    except Exception:
        return subs
    for row in data:
        for name in str(row.get("name_value", "")).splitlines():
            name = name.strip().lstrip("*.").lower()
            if name.endswith(domain) and all(c in "abcdefghijklmnopqrstuvwxyz0123456789.-" for c in name):
                subs.add(name)
    return subs


def resolve_host(host):
    try:
        infos = socket.getaddrinfo(host, None)
        ips = sorted({i[4][0] for i in infos})
        return host, ips
    except Exception:
        return host, []


def resolve_all(hosts, workers):
    live = {}
    with cf.ThreadPoolExecutor(max_workers=workers) as ex:
        for host, ips in ex.map(resolve_host, hosts):
            if ips:
                live[host] = ips
    return live


def scan_port(ip, port, timeout):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        if s.connect_ex((ip, port)) == 0:
            return port
    except Exception:
        return None
    finally:
        s.close()
    return None


def scan_ports(ip, ports, timeout, workers):
    found = []
    with cf.ThreadPoolExecutor(max_workers=workers) as ex:
        fut = {ex.submit(scan_port, ip, p, timeout): p for p in ports}
        for f in cf.as_completed(fut):
            p = f.result()
            if p is not None:
                found.append(p)
    return sorted(found)


def fetch(url, timeout):
    req = urllib.request.Request(url, headers={"user-agent": UA, "accept": "*/*"})
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
            headers = {k.lower(): v for k, v in r.headers.items()}
            body = r.read(400000).decode("utf-8", "replace")
            return r.status, headers, body, r.geturl()
    except urllib.error.HTTPError as e:
        headers = {k.lower(): v for k, v in (e.headers or {}).items()}
        return e.code, headers, "", url
    except Exception:
        return None, {}, "", url


def fingerprint(domain, timeout):
    res = {"url": None, "status": None, "tech": [], "headers": {}}
    for scheme in ("https", "http"):
        status, headers, body, final = fetch(f"{scheme}://{domain}", timeout)
        if status is None:
            continue
        res["url"] = final
        res["status"] = status
        res["headers"] = headers
        tech = set()
        for hk, label in TECH_HEADERS.items():
            if hk in headers:
                v = headers[hk]
                tech.add(f"{label}: {v}" if hk in ("server", "x-powered-by", "x-generator", "via") else label)
        cookie = headers.get("set-cookie", "").lower()
        for ck, label in TECH_COOKIES.items():
            if ck in cookie:
                tech.add(label)
        m = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', body, re.I)
        if m:
            tech.add(f"Generator: {m.group(1).strip()}")
        for pat, label in TECH_BODY:
            if re.search(pat, body, re.I):
                tech.add(label)
        res["tech"] = sorted(tech)
        break
    return res


def get_cert(host, timeout):
    pem = None
    try:
        pem = ssl.get_server_certificate((host, 443), timeout=timeout)
    except Exception:
        pass
    info = {"present": False}
    if not pem:
        return info
    info["present"] = True
    cert = {}
    try:
        import tempfile
        import os
        fd, path = tempfile.mkstemp(suffix=".pem")
        try:
            with os.fdopen(fd, "w") as f:
                f.write(pem)
            cert = ssl._ssl._test_decode_cert(path)
        finally:
            os.unlink(path)
    except Exception as e:
        info["note"] = f"certificat present mais parsing echoue ({e.__class__.__name__})"
        return info
    info["subject"] = ", ".join("=".join(x) for t in cert.get("subject", ()) for x in t)
    info["issuer"] = ", ".join("=".join(x) for t in cert.get("issuer", ()) for x in t)
    info["not_before"] = cert.get("notBefore")
    info["not_after"] = cert.get("notAfter")
    info["serial"] = cert.get("serialNumber")
    info["san"] = [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"]
    try:
        exp = dt.datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z")
        info["expired"] = dt.datetime.now(dt.timezone.utc).replace(tzinfo=None) > exp
    except Exception:
        pass
    return info


def esc(x):
    return html.escape(str(x))


def build_html(data):
    d = data
    now = dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    subs = d["subdomains"]
    dns = d["dns"]
    ports = d["ports"]
    cert = d["cert"]
    fp = d["fingerprint"]

    def rows_dns():
        if not dns:
            return "<tr><td colspan=2 class=muted>Aucun enregistrement.</td></tr>"
        out = []
        for t in DNS_TYPES:
            if t in dns:
                vals = "<br>".join(esc(v) for v in dns[t])
                out.append(f"<tr><td class=k>{t}</td><td>{vals}</td></tr>")
        return "".join(out)

    def rows_subs():
        if not subs:
            return "<tr><td colspan=2 class=muted>Aucun sous-domaine resolu.</td></tr>"
        out = []
        for h in sorted(subs):
            ips = "<br>".join(esc(i) for i in subs[h])
            out.append(f"<tr><td class=k>{esc(h)}</td><td>{ips}</td></tr>")
        return "".join(out)

    def rows_ports():
        if not ports:
            return "<tr><td colspan=3 class=muted>Aucun port ouvert detecte.</td></tr>"
        out = []
        for ip in sorted(ports):
            for p in ports[ip]:
                svc = COMMON_PORTS.get(p, "?")
                out.append(f"<tr><td class=k>{esc(ip)}</td><td>{p}</td><td>{esc(svc)}</td></tr>")
        return "".join(out)

    def tech_html():
        if not fp.get("tech"):
            return "<span class=muted>Aucune techno detectee.</span>"
        return "".join(f"<span class=chip>{esc(t)}</span>" for t in fp["tech"])

    def cert_html():
        if not cert.get("present"):
            return "<tr><td colspan=2 class=muted>Pas de certificat TLS (port 443 ferme ou echec).</td></tr>"
        if cert.get("note"):
            return f"<tr><td class=k>Etat</td><td>{esc(cert['note'])}</td></tr>"
        rows = []
        exp = cert.get("expired")
        badge = "<span class=bad>EXPIRE</span>" if exp else "<span class=ok>valide</span>" if exp is False else ""
        for k, label in [("subject", "Sujet"), ("issuer", "Emetteur"), ("not_before", "Valide des"),
                         ("not_after", "Valide jusqu'au"), ("serial", "Serial")]:
            if cert.get(k):
                extra = f" {badge}" if k == "not_after" else ""
                rows.append(f"<tr><td class=k>{label}</td><td>{esc(cert[k])}{extra}</td></tr>")
        if cert.get("san"):
            rows.append(f"<tr><td class=k>SAN</td><td>{'<br>'.join(esc(s) for s in cert['san'])}</td></tr>")
        return "".join(rows)

    def hv(v):
        v = str(v)
        return esc(v) if len(v) <= 220 else esc(v[:220]) + "<span class=muted> ... [+" + str(len(v) - 220) + " car.]</span>"

    hdr_rows = "".join(
        f"<tr><td class=k>{esc(k)}</td><td><div class=val>{hv(v)}</div></td></tr>" for k, v in sorted(fp.get("headers", {}).items())
    ) or "<tr><td colspan=2 class=muted>Aucun en-tete.</td></tr>"

    open_count = sum(len(v) for v in ports.values())

    return f"""<!doctype html>
<html lang=fr><head><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1">
<title>Recon - {esc(d['domain'])}</title>
<style>
:root{{--bg:#07080a;--panel:#0d0f13;--panel2:#0a0b0e;--line:#1c1f26;--line2:#2a2e38;--text:#d4d8e0;--mut:#656b78;--ac:#4ade80;--ac2:#22d3ee;--bad:#f0616d;--amb:#e0a458}}
*{{box-sizing:border-box}}
body{{margin:0;background:var(--bg);color:var(--text);font:14px/1.55 "SF Mono",ui-monospace,"JetBrains Mono","Cascadia Code",Consolas,monospace;padding:0}}
.wrap{{max-width:1040px;margin:0 auto;padding:0 20px 60px}}
.top{{border-bottom:1px solid var(--line2);padding:26px 0 18px;margin-bottom:0}}
.top .tag{{color:var(--ac);font-size:11px;letter-spacing:.22em;text-transform:uppercase}}
h1{{font-size:30px;margin:8px 0 6px;font-weight:600;letter-spacing:-.01em}}
h1 b{{color:var(--ac)}}
.sub{{color:var(--mut);font-size:12px}}
.sub b{{color:var(--text);font-weight:600}}
.warn{{border:1px solid var(--line2);border-left:3px solid var(--amb);background:var(--panel);color:var(--amb);padding:11px 14px;font-size:12px;margin:18px 0 0;letter-spacing:.01em}}
.grid{{display:grid;grid-template-columns:repeat(4,1fr);gap:0;margin:22px 0;border:1px solid var(--line2)}}
.stat{{background:var(--panel);padding:16px 16px;border-right:1px solid var(--line2)}}
.stat:last-child{{border-right:0}}
.stat .n{{font-size:30px;font-weight:600;line-height:1;color:var(--ac2)}}
.stat .l{{color:var(--mut);font-size:10.5px;text-transform:uppercase;letter-spacing:.12em;margin-top:8px}}
section{{background:var(--panel);border:1px solid var(--line2);margin:14px 0}}
section h2{{font-size:12px;margin:0;padding:11px 16px;border-bottom:1px solid var(--line2);color:var(--mut);text-transform:uppercase;letter-spacing:.16em;font-weight:600;background:var(--panel2)}}
section h2::before{{content:"// ";color:var(--ac)}}
.body{{padding:4px 16px}}
.pad{{padding:14px 16px}}
table{{width:100%;border-collapse:collapse;font-size:12.5px}}
td{{padding:8px 10px;border-top:1px solid var(--line);vertical-align:top;word-break:break-word;line-height:1.7}}
tr:first-child td{{border-top:0}}
.val{{max-height:140px;overflow:auto;white-space:pre-wrap}}
.val::-webkit-scrollbar{{width:8px;height:8px}}
.val::-webkit-scrollbar-thumb{{background:var(--line2)}}
.k{{color:var(--ac2);white-space:nowrap;width:1%;font-weight:600;padding-right:22px}}
.muted{{color:var(--mut)}}
.chip{{display:inline-block;background:var(--panel2);border:1px solid var(--line2);padding:5px 10px;margin:0 6px 6px 0;font-size:12px;color:var(--text)}}
.ok{{color:var(--ac);font-weight:600}}
.bad{{color:var(--bad);font-weight:600}}
details summary{{cursor:pointer;color:var(--mut);font-size:12px;padding:10px 0}}
footer{{color:var(--mut);font-size:11px;margin-top:26px;border-top:1px solid var(--line);padding-top:14px;letter-spacing:.08em}}
@media(max-width:680px){{.grid{{grid-template-columns:repeat(2,1fr)}}.stat:nth-child(2){{border-right:0}}.stat:nth-child(1),.stat:nth-child(2){{border-bottom:1px solid var(--line2)}}}}
</style></head>
<body><div class=wrap>
<div class=top>
  <div class=tag>OSINT Recon // V1.0.0</div>
  <h1>&gt; recon <b>{esc(d['domain'])}</b></h1>
  <div class=sub>scan <b>{now}</b> &middot; apex {esc(', '.join(d['apex_ips']) or 'n/a')}</div>
</div>
<div class=warn>[!] Usage autorise uniquement : domaines que tu possedes ou pour lesquels tu as une autorisation ecrite. La reconnaissance non autorisee peut etre illegale.</div>
<div class=grid>
  <div class=stat><div class=n>{len(subs)}</div><div class=l>Sous-domaines</div></div>
  <div class=stat><div class=n>{sum(len(v) for v in dns.values())}</div><div class=l>Enreg. DNS</div></div>
  <div class=stat><div class=n>{open_count}</div><div class=l>Ports ouverts</div></div>
  <div class=stat><div class=n>{len(fp.get('tech',[]))}</div><div class=l>Technologies</div></div>
</div>
<section><h2>DNS</h2><div class=body><table>{rows_dns()}</table></div></section>
<section><h2>Sous-domaines [{len(subs)}]</h2><div class=body><table>{rows_subs()}</table></div></section>
<section><h2>Ports ouverts</h2><div class=body><table>{('<tr><td class=k>IP</td><td>Port</td><td>Service</td></tr>' if ports else '')}{rows_ports()}</table></div></section>
<section><h2>Technologies</h2><div class=pad>{tech_html()}
<details><summary>[+] en-tetes HTTP ({len(fp.get('headers',{}))})</summary><table>{hdr_rows}</table></details></div></section>
<section><h2>Certificat TLS</h2><div class=body><table>{cert_html()}</table></div></section>
<footer>OSINT Recon V1.0.0 // By Jv Perm // {esc(d['domain'])}</footer>
</div></body></html>"""


def run(domain, args):
    print(f"[*] Cible : {domain}", file=sys.stderr)
    _, apex_ips = resolve_host(domain)
    print(f"[*] IP apex : {', '.join(apex_ips) or 'non resolu'}", file=sys.stderr)

    print("[*] DNS...", file=sys.stderr)
    dns = gather_dns(domain, args.timeout)

    print("[*] Sous-domaines (crt.sh)...", file=sys.stderr)
    cand = crtsh_subs(domain, max(args.timeout, 15))
    cand.add(domain)
    if not args.no_bruteforce:
        cand.update(f"{w}.{domain}" for w in WORDLIST)
    print(f"[*] Resolution de {len(cand)} candidats...", file=sys.stderr)
    subs = resolve_all(sorted(cand), args.workers)

    scan_targets = set(apex_ips)
    for ips in subs.values():
        scan_targets.update(ips)
    ports_sel = args.ports or sorted(COMMON_PORTS)
    ports = {}
    if not args.no_ports:
        print(f"[*] Scan ports sur {len(scan_targets)} IP...", file=sys.stderr)
        for ip in sorted(scan_targets):
            op = scan_ports(ip, ports_sel, args.timeout, args.workers)
            if op:
                ports[ip] = op

    print("[*] Fingerprint HTTP...", file=sys.stderr)
    fp = fingerprint(domain, args.timeout)

    print("[*] Certificat TLS...", file=sys.stderr)
    cert = get_cert(domain, args.timeout)

    return {"domain": domain, "apex_ips": apex_ips, "dns": dns,
            "subdomains": subs, "ports": ports, "fingerprint": fp, "cert": cert}


def main(argv=None):
    ap = argparse.ArgumentParser(description="OSINT Recon - reconnaissance passive/active avec rapport HTML.")
    ap.add_argument("domain", help="domaine cible (ex: example.com)")
    ap.add_argument("-o", "--output", help="fichier HTML de sortie (defaut: recon_<domaine>.html)")
    ap.add_argument("-p", "--ports", help="ports a scanner, ex: 80,443,8080 (defaut: liste commune)")
    ap.add_argument("-t", "--timeout", type=float, default=4.0, help="timeout reseau en secondes (defaut 4)")
    ap.add_argument("-w", "--workers", type=int, default=100, help="threads concurrents (defaut 100)")
    ap.add_argument("--no-bruteforce", action="store_true", help="pas de bruteforce de sous-domaines")
    ap.add_argument("--no-ports", action="store_true", help="pas de scan de ports")
    ap.add_argument("-y", "--yes", action="store_true", help="confirme l'autorisation sans prompt")
    a = ap.parse_args(argv)

    domain = a.domain.strip().lower().replace("https://", "").replace("http://", "").strip("/")
    if not re.match(r"^[a-z0-9.-]+\.[a-z]{2,}$", domain):
        ap.error("domaine invalide")

    if a.ports:
        try:
            a.ports = sorted({int(x) for x in a.ports.split(",") if x.strip()})
        except ValueError:
            ap.error("--ports invalide")
    else:
        a.ports = None

    if not a.yes:
        print(f"Confirme que tu es autorise a scanner '{domain}'. Taper 'oui' : ", end="", file=sys.stderr)
        try:
            if input().strip().lower() not in ("oui", "o", "yes", "y"):
                print("Annule.", file=sys.stderr)
                return 1
        except EOFError:
            print("\nPas de confirmation (utilise -y si autorise). Annule.", file=sys.stderr)
            return 1

    data = run(domain, a)
    out = a.output or f"recon_{domain}.html"
    with open(out, "w", encoding="utf-8") as f:
        f.write(build_html(data))
    print(f"[+] Rapport ecrit : {out}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
