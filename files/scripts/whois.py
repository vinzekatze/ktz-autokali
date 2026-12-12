import dns.resolver
import dns.exception
import ipwhois
import argparse
import ipaddress
import random
import string
import os
from concurrent.futures import ThreadPoolExecutor, as_completed
from tabulate import tabulate

headers = ["host", "domain", "cidr", "type", "name", "description"]
data4 = {}
data6 = {}
resolved = []
notresolved = []
wildcard_hits = []   # [name, "ip1,ip2", matched_parent]
takeover = []        # [name, cname, provider, kind]  kind: DANGLING / CHECK
targets = []

# Провайдеры, у которых повисший/непривязанный CNAME часто означает subdomain takeover.
# Совпадение по суффиксу CNAME. Список — кандидаты для РУЧНОЙ проверки (особенно HTTP-уровень).
TAKEOVER_PROVIDERS = {
    "herokuapp.com": "Heroku",
    "herokudns.com": "Heroku",
    "github.io": "GitHub Pages",
    "s3.amazonaws.com": "AWS S3",
    "s3-website": "AWS S3 website",
    "cloudfront.net": "AWS CloudFront",
    "elasticbeanstalk.com": "AWS Elastic Beanstalk",
    "azurewebsites.net": "Azure App Service",
    "cloudapp.net": "Azure",
    "cloudapp.azure.com": "Azure",
    "trafficmanager.net": "Azure Traffic Manager",
    "blob.core.windows.net": "Azure Blob",
    "azureedge.net": "Azure CDN",
    "netlify.app": "Netlify",
    "netlify.com": "Netlify",
    "vercel.app": "Vercel",
    "vercel-dns.com": "Vercel",
    "ghost.io": "Ghost",
    "fastly.net": "Fastly",
    "pantheonsite.io": "Pantheon",
    "wpengine.com": "WP Engine",
    "zendesk.com": "Zendesk",
    "readthedocs.io": "ReadTheDocs",
    "surge.sh": "Surge.sh",
    "bitbucket.io": "Bitbucket",
    "fly.dev": "Fly.io",
    "onrender.com": "Render",
    "hf.space": "HuggingFace Spaces",
    "gradio.live": "Gradio",
    "ngrok.io": "ngrok",
    "ngrok-free.app": "ngrok",
    "statuspage.io": "Statuspage",
    "helpscoutdocs.com": "HelpScout",
    "bigcartel.com": "Big Cartel",
    "myshopify.com": "Shopify",
    "tumblr.com": "Tumblr",
    "wordpress.com": "WordPress",
    "unbounce.com": "Unbounce",
    "launchrock.com": "LaunchRock",
    "webflow.io": "Webflow",
}

resolver = dns.resolver.Resolver()
resolver.timeout = 3
resolver.lifetime = 5

wildcard_cache = {}   # parent -> {"A": set, "AAAA": set}


def flush_print(*a, **kw):
    kw.setdefault("flush", True)
    print(*a, **kw)


def return_print(text, chars_to_clean):
    textlen = len(text)
    print(" " * chars_to_clean, end="\r", flush=True)
    print(text, end="\r", flush=True)
    return(textlen)


def list_get(list, i, default=None):
    try:
        return list[i]
    except IndexError:
        return default


def DnsDataUpdate(ip, domain, datadict):
    if ip not in datadict:
        datadict.update({ip: {"domains": [domain] if domain else [], "netinfo": []}})
    elif domain and domain not in datadict[ip]["domains"]:
        datadict[ip]["domains"].append(domain)


def AddToList(list, elem):
    if elem not in list:
        list.append(elem)


def resolve_set(target, query):
    """Вернуть множество ответов (строки) для типа query или пустое множество."""
    try:
        results = resolver.resolve(target, query, search=False, tcp=False)
        return set(r.to_text() for r in results)
    except (dns.resolver.NoAnswer, dns.resolver.NoNameservers,
            dns.resolver.NXDOMAIN, dns.exception.Timeout):
        return set()
    except Exception:
        return set()


def get_cname(target):
    """Непосредственный CNAME цели (без точки на конце) или None."""
    try:
        results = resolver.resolve(target, "CNAME", search=False, tcp=False)
        return results[0].to_text().rstrip(".")
    except (dns.resolver.NoAnswer, dns.resolver.NoNameservers,
            dns.resolver.NXDOMAIN, dns.exception.Timeout):
        return None
    except Exception:
        return None


def match_provider(cname):
    if not cname:
        return None
    c = cname.lower()
    for suffix, name in TAKEOVER_PROVIDERS.items():
        if suffix in c:
            return name
    return None


def to_net(ip):
    """IP -> сеть провайдера для сравнения с wildcard-пулом: /24 для IPv4, /48 для IPv6."""
    try:
        addr = ipaddress.ip_address(ip)
        prefix = 24 if addr.version == 4 else 48
        return ipaddress.ip_network(f"{ip}/{prefix}", strict=False)
    except Exception:
        return None


def ip_in_nets(ip, nets):
    try:
        addr = ipaddress.ip_address(ip)
    except Exception:
        return False
    return any(addr in n for n in nets)


def ancestors(host):
    """Родительские домены для wildcard-проб: от ближайшего родителя до 2-лейбловой зоны."""
    parts = host.split(".")
    out = []
    for i in range(1, len(parts) - 1):
        out.append(".".join(parts[i:]))
    return out


def expand_inputs(values):
    """Каждое значение: если это существующий файл — читаем построчно (стримом), иначе берём как строку."""
    out = []
    for v in values or []:
        v = v.strip() if isinstance(v, str) else v
        if not v:
            continue
        if os.path.isfile(v):
            with open(v, encoding="utf8", errors="replace") as f:
                out.extend(s.strip() for s in f if s.strip())
        else:
            out.append(v)
    return out


def get_wildcard_ips(parent, probes):
    """Проба wildcard: резолвим несколько случайных несуществующих имён под parent (A/AAAA + CNAME baseline)."""
    if parent in wildcard_cache:
        return wildcard_cache[parent]
    ips = {"A": set(), "AAAA": set(), "cname": set()}
    for _ in range(probes):
        label = "".join(random.choices(string.ascii_lowercase + string.digits, k=20))
        fqdn = f"{label}.{parent}"
        ips["A"] |= resolve_set(fqdn, "A")
        ips["AAAA"] |= resolve_set(fqdn, "AAAA")
        c = get_cname(fqdn)
        if c:
            ips["cname"].add(c.lower())
    wildcard_cache[parent] = ips
    return ips


WHOIS_TIMEOUT = 5


def WhoisTarget(ip, list):
    """RDAP-лукап (HTTPS): быстрее и надёжнее легаси-WHOIS по порту 43."""
    try:
        obj = ipwhois.IPWhois(ip, timeout=WHOIS_TIMEOUT)
        result = obj.lookup_rdap(retry_count=2, depth=0, rate_limit_timeout=WHOIS_TIMEOUT)
        list.append([result.get("asn_cidr"), "ASN", result.get("asn"), result.get("asn_description")])
        net = result.get("network") or {}
        list.append([net.get("cidr"), "NET", net.get("name"), net.get("handle")])
    except Exception:
        list.append(["?", "?", "?", None])


def MakeTable(data, table):
    ipsorted = [str(i) for i in sorted([ipaddress.ip_address(j) for j in data.keys()])]
    for ip in ipsorted:
        iter = max(len(data[ip]["domains"]), len(data[ip]["netinfo"]))
        for i in range(0, iter):
            table.append([ip if i == 0 else None,
                         list_get(data[ip]["domains"], i),
                         list_get(list_get(data[ip]["netinfo"], i, default=[]), 0),
                         list_get(list_get(data[ip]["netinfo"], i, default=[]), 1),
                         list_get(list_get(data[ip]["netinfo"], i, default=[]), 2),
                         list_get(list_get(data[ip]["netinfo"], i, default=[]), 3)]
                         )


def resolve_one(target):
    a = resolve_set(target, "A")
    aaaa = resolve_set(target, "AAAA")
    cname = get_cname(target)
    return [target, a, aaaa, cname, match_provider(cname)]


def classify_and_resolve(targets, probes, wildcard_filter, dns_threads):
    """Первый проход: резолв + CNAME (параллельно). Затем wildcard-детект. Затем раскладка по data4/data6."""
    collected = []   # [name, a_set, aaaa_set, cname, provider]
    total = len(targets)
    textlen = 1
    ex = ThreadPoolExecutor(max_workers=max(1, dns_threads))
    futures = [ex.submit(resolve_one, t) for t in targets]
    try:
        for fut in as_completed(futures):
            collected.append(fut.result())
            textlen = return_print(f"Resolving {len(collected)}/{total} ...", textlen)
        ex.shutdown(wait=True)
    except KeyboardInterrupt:
        ex.shutdown(wait=False, cancel_futures=True)
        raise
    print(" " * textlen, end="\r")
    flush_print(f"Resolve complete ({total} targets)")

    # Wildcard-пробы только для родителей тех целей, что реально зарезолвились (параллельно)
    if wildcard_filter:
        need_parents = set()
        for name, a, aaaa, cname, provider in collected:
            if a or aaaa:
                need_parents.update(ancestors(name))
        if need_parents:
            ex = ThreadPoolExecutor(max_workers=max(1, dns_threads))
            futs = [ex.submit(get_wildcard_ips, p, probes) for p in sorted(need_parents)]
            try:
                for _ in as_completed(futs):
                    pass
                ex.shutdown(wait=True)
            except KeyboardInterrupt:
                ex.shutdown(wait=False, cancel_futures=True)
                raise
            flush_print(f"Wildcard probing complete ({len(need_parents)} parents)")

    # Классификация
    for name, a, aaaa, cname, provider in collected:
        all_ips = a | aaaa
        if all_ips:
            is_wc = False
            matched_parent = None
            if wildcard_filter:
                wc_a, wc_aaaa, base_cnames = set(), set(), set()
                for anc in ancestors(name):
                    wc = wildcard_cache.get(anc)
                    if wc:
                        wc_a |= wc["A"]
                        wc_aaaa |= wc["AAAA"]
                        base_cnames |= wc["cname"]
                # сравнение по подсети провайдера (/24, /48) — ловит ротирующиеся пулы
                base_nets = {n for n in (to_net(ip) for ip in (wc_a | wc_aaaa)) if n}
                if base_nets and all(ip_in_nets(ip, base_nets) for ip in all_ips):
                    is_wc = True
                    for anc in ancestors(name):
                        wc = wildcard_cache.get(anc)
                        if wc and (wc["A"] or wc["AAAA"]):
                            matched_parent = anc
                            break
                    # CNAME-rescue: собственный CNAME, которого нет у wildcard-baseline → настоящий хост
                    if cname and cname.lower() not in base_cnames:
                        is_wc = False
            if is_wc:
                wildcard_hits.append([name, ",".join(sorted(all_ips)), matched_parent or "?"])
                continue
            # Реальный хост → в таблицу атрибуции
            for ip in a:
                DnsDataUpdate(ip=ip, domain=name, datadict=data4)
            for ip in aaaa:
                DnsDataUpdate(ip=ip, domain=name, datadict=data6)
            AddToList(resolved, name)
            # Резолвится, но сидит на takeover-склонном провайдере → проверить вручную по HTTP
            if provider:
                takeover.append([name, cname, provider, "CHECK"])
        else:
            # Нет A/AAAA
            if cname:
                # Повисший CNAME: цель не резолвится, но запись есть
                cname_alive = bool(resolve_set(cname, "A") or resolve_set(cname, "AAAA"))
                kind = "CHECK" if cname_alive else "DANGLING"
                takeover.append([name, cname, provider or "(unknown)", kind])
            else:
                AddToList(notresolved, name)


def IPType(ip):
    try:
        return(type(ipaddress.ip_address(ip)))
    except Exception:
        return(None)


#############
# Старт
parser = argparse.ArgumentParser()
parser.add_argument("--domains", nargs='*',
                    help="домены или пути к файлам со списком доменов (определяется автоматически)")
parser.add_argument("--ips", nargs='*',
                    help="IP или пути к файлам со списком IP (определяется автоматически)")
parser.add_argument("--output")
parser.add_argument("--no-wildcard-filter", action="store_true",
                    help="не отфильтровывать wildcard-хосты (показать все)")
parser.add_argument("--wildcard-probes", type=int, default=3,
                    help="число случайных проб на wildcard-детект (default 3)")
parser.add_argument("--dns-threads", type=int, default=30,
                    help="число параллельных DNS-резолвов (default 30)")
parser.add_argument("--whois-threads", type=int, default=10,
                    help="число параллельных RDAP-лукапов (default 10)")
parser.add_argument("--whois-timeout", type=int, default=5,
                    help="таймаут одного RDAP-лукапа, сек (default 5)")
args = parser.parse_args()
WHOIS_TIMEOUT = args.whois_timeout

# Считывание доменов (строки и/или файлы — определяет expand_inputs)
targets.extend(expand_inputs(args.domains))

uniq_targets = []
for target in targets:
    if target and target not in uniq_targets:
        uniq_targets.append(target)

# Считывание IP (строки и/или файлы)
readed_ips = expand_inputs(args.ips)

if readed_ips:
    for ip in readed_ips:
        if not ip:
            continue
        if IPType(ip) is ipaddress.IPv4Address:
            DnsDataUpdate(ip, None, data4)
        if IPType(ip) is ipaddress.IPv6Address:
            DnsDataUpdate(ip, None, data6)

def _whois_job(item):
    ip, dd = item
    WhoisTarget(ip, dd[ip]["netinfo"])


print()
interrupted = False
try:
    if uniq_targets:
        classify_and_resolve(uniq_targets, args.wildcard_probes,
                             not args.no_wildcard_filter, args.dns_threads)
    if data4 or data6:
        all_ips = [(ip, data4) for ip in data4] + [(ip, data6) for ip in data6]
        flush_print(f"Whois (RDAP): {len(all_ips)} IP, потоков {args.whois_threads} ...")
        ex = ThreadPoolExecutor(max_workers=max(1, args.whois_threads))
        futures = [ex.submit(_whois_job, item) for item in all_ips]
        try:
            for _ in as_completed(futures):
                pass
            ex.shutdown(wait=True)
        except KeyboardInterrupt:
            flush_print("\n[interrupted] отменяю оставшиеся RDAP-лукапы ...")
            ex.shutdown(wait=False, cancel_futures=True)
            raise
        flush_print("Whois complete")
        flush_print()
except KeyboardInterrupt:
    interrupted = True
    flush_print("\n[interrupted] печатаю частичные результаты ...\n")


table = []
MakeTable(data4, table)
MakeTable(data6, table)

out_blocks = []
if table:
    out_table = f'{tabulate(table, headers, tablefmt="simple")}\n\n\n'
    flush_print(out_table, end='')
    out_blocks.append(out_table)
else:
    flush_print("Nothing found\n")

if takeover:
    th = ["domain", "cname", "provider", "flag"]
    out_takeover = ("=== Subdomain takeover candidates (verify manually) ===\n"
                    f'{tabulate(takeover, th, tablefmt="simple")}\n\n\n')
    flush_print(out_takeover, end='')
    out_blocks.append(out_takeover)

if wildcard_hits:
    wh = ["domain", "resolved_ip(s)", "wildcard_parent"]
    out_wc = (f"=== Wildcard-filtered ({len(wildcard_hits)} hosts dropped as *.parent noise) ===\n"
              f'{tabulate(wildcard_hits, wh, tablefmt="simple")}\n\n\n')
    flush_print(out_wc, end='')
    out_blocks.append(out_wc)

if notresolved:
    out_not_resolved = f'Not resolved: {", ".join(notresolved)}\n\n\n'
    flush_print(out_not_resolved, end='')
    out_blocks.append(out_not_resolved)

if args.output:
    with open(args.output, 'a', encoding="utf-8") as fp:
        for block in out_blocks:
            fp.write(block)

# Если был Ctrl+C — выходим немедленно, не дожидаясь висящих в сети воркеров (не-daemon)
if interrupted:
    os._exit(130)
