#!/usr/bin/env python3
"""
reqmutator v3 — "мутатор" структуры запроса к эндпоинту.
Берёт сырой HTTP-запрос (как из Burp), разбирает тело в объектную модель (с вложенностью)
и перебирает, ЧТО ещё эндпоинт готов принять (скрытые способы взаимодействия):
  - content-type (form/json/xml/yaml/multipart) с ВЕРНОЙ вложенной перекодировкой (JSON<->XML)
  - методы, placement (тело/query), method-override (заголовок и _method)
  - структурный коэрсинг (скаляр<->массив/объект, HPP, param[])
  - JSON parser-дифф (дубль ключа, регистр), charset-трюки, CT header-switch
  - XML-структурные пробы (DOCTYPE/namespace/CDATA — как структуры, не XXE-пейлоады)
  - mass-assignment проба (подкидывание привилегированных ключей)
  - upload-режим для multipart-файла (расширение/CT части/контент/filename-трюки)
Движок: baseline-дифф (status/длина/resp-CT) + CANARY-рефлексия (значения-токены -> видно,
что тело реально распарсено и какие поля/пути эхаются).
Это инструмент ПОИСКА ВАЛИДНЫХ СТРУКТУР, не сканер уязвимостей.

Запуск: python3 -I reqmutator.py request.txt [--http] [--unique] [--timeout 10]
"""
import sys
import re
import json
import random
import string
import argparse
import warnings
import xml.etree.ElementTree as ET
from urllib.parse import urlencode, parse_qsl, urlparse, urlunparse
import requests

warnings.filterwarnings("ignore")


def my_print(t=""):
    print(t); sys.stdout.flush()


class C:
    RESET = "\033[0m"; BOLD = "\033[1m"; DIM = "\033[2m"
    RED = "\033[1;91m"; GREEN = "\033[1;92m"; YEL = "\033[1;93m"
    BLUE = "\033[1;94m"; CYAN = "\033[1;96m"; GRAY = "\033[0;37m"


def rnd(n=16):
    return "".join(random.choices(string.ascii_letters + string.digits, k=n))


# ── полный лог req/resp (append) с id проверки ────────────────────
LOGFH = None
_RUN = "".join(random.choices(string.ascii_lowercase + string.digits, k=4))
_SEQ = [0]
RESP_CAP = 3000

def next_id():
    _SEQ[0] += 1
    return f"{_RUN}-{_SEQ[0]:03d}"

def log_xchg(rid, r):
    """Чистый raw HTTP (запрос копипастится прямо в Burp), ответ обрезан.
    Разметка — отдельными строками-разделителями, без префиксов на строках HTTP."""
    if not LOGFH:
        return
    req = r.request
    u = urlparse(req.url)
    pq = u.path + (("?" + u.query) if u.query else "")
    b = req.body
    if isinstance(b, bytes):
        b = b.decode("utf-8", "replace")
    rt = r.text
    resp_cut = rt[:RESP_CAP] + (f"\n...(+{len(rt)-RESP_CAP}b truncated — скопируй REQUEST в Burp для полного ответа)" if len(rt) > RESP_CAP else "")
    out = [f"\n{'='*72}", f"[{rid}]  {req.method} {req.url}", f"{'='*72}",
           "--- REQUEST ---", f"{req.method} {pq} HTTP/1.1", f"Host: {u.netloc}"]
    out += [f"{k}: {v}" for k, v in req.headers.items() if k.lower() != "host"]
    out += ["", b or "", "--- RESPONSE (truncated) ---", f"HTTP/1.1 {r.status_code} {r.reason}"]
    out += [f"{k}: {v}" for k, v in r.headers.items()]
    out += ["", resp_cut]
    LOGFH.write("\n".join(out) + "\n")
    LOGFH.flush()

def log_err(rid, method, url, e):
    if LOGFH:
        LOGFH.write(f"\n{'='*72}\n[{rid}]  {method} {url}\n{'='*72}\n!!! ERROR {type(e).__name__}: {e}\n")
        LOGFH.flush()


# ── парсинг запроса / тела в объектную модель ─────────────────────
def parse_request(text):
    text = text.replace("\r\n", "\n")
    head, _, body = text.partition("\n\n")
    lines = head.split("\n")
    method, path, _ = (lines[0].split(" ", 2) + ["", ""])[:3]
    headers = {}
    for ln in lines[1:]:
        if ":" in ln:
            k, v = ln.split(":", 1)
            headers[k.strip()] = v.strip()
    return method.upper(), path, headers, body


def _strip_ns(t):
    return t.split("}")[-1]


def _el_to_obj(el):
    kids = list(el)
    if not kids:
        return el.text or ""
    d = {}
    for c in kids:
        t, v = _strip_ns(c.tag), _el_to_obj(c)
        if t in d:
            d[t] = d[t] if isinstance(d[t], list) else [d[t]]
            d[t].append(v)
        else:
            d[t] = v
    return d


def parse_body(headers, body, path):
    """Вернуть (источник, объект-данные). Объект: dict/list/скаляр с вложенностью."""
    ct = "".join(v.lower() for k, v in headers.items() if k.lower() == "content-type")
    body = body.strip()
    if body:
        if "json" in ct or body[:1] in "{[":
            try:
                return "json", json.loads(body)
            except Exception:
                pass
        if "xml" in ct or body.lstrip()[:1] == "<":
            try:
                root = ET.fromstring(body)
                return "xml", {_strip_ns(root.tag): _el_to_obj(root)}
            except Exception:
                pass
        if "urlencoded" in ct or ("=" in body and "\n" not in body.strip()):
            return "form", dict(parse_qsl(body, keep_blank_values=True))
        if "multipart" in ct:
            return "multipart", dict(re.findall(r'name="([^"]+)"\r?\n\r?\n(.*?)(?=\r?\n--)', body, re.S))
    q = urlparse("http://x" + path).query
    if q:
        return "query", dict(parse_qsl(q, keep_blank_values=True))
    return "none", {}


# ── flatten (вложенность -> bracket-ключи a[b][0]) ────────────────
def flatten(obj, prefix=""):
    out = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            out += flatten(v, f"{prefix}[{k}]" if prefix else str(k))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            out += flatten(v, f"{prefix}[{i}]")
    else:
        out.append((prefix, "" if obj is None else obj))
    return out


# ── кодировщики (объект -> (content-type, тело)) ──────────────────
def _esc(s):
    return str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

def enc_json(obj):
    return "application/json", json.dumps(obj)

def enc_xml(obj):
    """Верная рекурсивная перекодировка (вложенность сохраняется)."""
    def e(tag, val):
        tag = re.sub(r"[^\w.\-]", "_", str(tag)) or "node"
        if isinstance(val, dict):
            return f"<{tag}>" + "".join(e(k, v) for k, v in val.items()) + f"</{tag}>"
        if isinstance(val, list):
            return "".join(e(tag, v) for v in val)
        return f"<{tag}>{_esc(val)}</{tag}>"
    if isinstance(obj, dict) and len(obj) == 1:
        k = next(iter(obj)); inner = e(k, obj[k])
    else:
        inner = e("root", obj)
    return "application/xml", '<?xml version="1.0"?>' + inner

def enc_form(obj):
    return "application/x-www-form-urlencoded", urlencode([(k, str(v)) for k, v in flatten(obj)])

def enc_yaml(obj):
    return "application/x-yaml", "".join(f"{k}: {v}\n" for k, v in flatten(obj))

def enc_multipart(obj):
    b = "----reqmut" + rnd(16)
    body = "".join(f'--{b}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n' for k, v in flatten(obj))
    return f"multipart/form-data; boundary={b}", body + f"--{b}--\r\n"

ENCODERS = {"form": enc_form, "json": enc_json, "xml": enc_xml, "yaml": enc_yaml, "multipart": enc_multipart}


# ── значения-метки + код-агностичная классификация ответа ─────────
ALL_VALUES = set()

def tag_values(obj, uniq=False):
    """Разметить листья. По умолчанию — ОРИГИНАЛЬНЫЕ значения (работает dup-оракул:
    повторный запрос даёт ту же ошибку → парсер жив). --unique → свежие уникальные
    (для stateful-create). Возврат: (объект, vmap путь->значение)."""
    vmap, tag, cnt = {}, rnd(5).lower(), [0]
    def walk(o, path=""):
        if isinstance(o, dict):
            return {k: walk(v, f"{path}.{k}" if path else str(k)) for k, v in o.items()}
        if isinstance(o, list):
            return [walk(v, f"{path}[{i}]") for i, v in enumerate(o)]
        if uniq:
            val = f"m{rnd(8).lower()}@test.local" if "mail" in path.lower() else f"zq{tag}{cnt[0]}{rnd(5).lower()}q"
        else:
            val = o
        vmap[path] = val; cnt[0] += 1
        if isinstance(val, str):
            ALL_VALUES.add(val)
        return val
    return walk(obj), vmap

def reflected(body, vmap):
    body = body or ""
    return [p or "·" for p, v in vmap.items() if isinstance(v, str) and len(v) >= 5 and v in body]

_CLASSES = {}

def norm_body(body):
    """Убрать из тела всё изменчивое (наши значения, цифры/id/таймстемпы, пробелы)."""
    b = body or ""
    for v in sorted((x for x in ALL_VALUES if len(x) >= 3), key=len, reverse=True):
        b = b.replace(v, "§")
    b = re.sub(r"\d+", "#", b)
    b = re.sub(r"\s+", " ", b)
    return b[:3000]

def classify(body):
    """Код-агностичная группировка: первый (baseline) ответ = 'base', иные различимые → b1,b2…"""
    nb = norm_body(body)
    if nb not in _CLASSES:
        _CLASSES[nb] = "base" if not _CLASSES else f"b{len(_CLASSES)}"
    return _CLASSES[nb]


# ── отправка / строка вывода ──────────────────────────────────────
def base_headers(headers):
    drop = {"content-length", "content-type", "host", "transfer-encoding", "connection", "accept-encoding"}
    return {k: v for k, v in headers.items() if k.lower() not in drop}

def send(S, method, url, headers, params=None, data=None, ctype=None, timeout=10):
    rid = next_id()
    h = dict(headers)
    if ctype:
        h["Content-Type"] = ctype
    try:
        r = S.request(method, url, headers=h, params=params,
                      data=data.encode() if isinstance(data, str) else data,
                      timeout=timeout, verify=False, allow_redirects=False)
        log_xchg(rid, r)
        return (r.status_code, len(r.content), r.headers.get("Content-Type", "").split(";")[0],
                r.headers.get("Allow", ""), r.text[:200000], rid)
    except Exception as e:
        log_err(rid, method, url, e)
        return ("ERR", type(e).__name__, "", "", "", rid)

def row(method, where, reqct, sig, baseline, cmap=None):
    status, rlen, rct, allow, body, rid = sig
    reqct_disp = (reqct or "—").split(";")[0]
    color = C.GRAY
    if status == "ERR":
        color, rlen = C.RED, "-"
    elif isinstance(status, int):
        if 200 <= status < 300: color = C.GREEN
        elif 400 <= status < 500: color = C.YEL
        elif status >= 500: color = C.RED
    # код-агностичный сигнал: класс ответа (base = как baseline, иной = кандидат)
    cls = "err" if status == "ERR" else classify(body)
    clsd = f"{C.DIM}cls=base{C.RESET}" if cls == "base" else f"{C.CYAN}cls={cls}{C.RESET}"
    refl = ""
    if cmap:
        rf = reflected(body, cmap)
        if rf:
            refl = f" {C.BLUE}refl:{','.join(rf)}{C.RESET}"
    return (f"  {C.DIM}{rid}{C.RESET} {color}{str(status):<5}{C.RESET} {C.DIM}{method:<7}{C.RESET} "
            f"{where:<11} {reqct_disp:<22} {C.DIM}len={str(rlen):<6} {(rct or ''):<16}{C.RESET} {clsd}{refl}")


# ── upload-режим ──────────────────────────────────────────────────
def parse_multipart_file(body, ctype):
    if "multipart" not in (ctype or "").lower() or 'filename="' not in body:
        return None
    fm = re.search(r'name="([^"]+)";\s*filename="([^"]*)"\r?\n(?:Content-Type:\s*([^\r\n]+)\r?\n)?\r?\n(.*?)\r?\n--',
                   body, re.S | re.I)
    if not fm:
        return None
    extra = dict(re.findall(r'name="([^"]+)"\r?\n\r?\n(.*?)\r?\n--', body, re.S))
    return {"field": fm.group(1), "filename": fm.group(2) or "file",
            "ct": (fm.group(3) or "application/octet-stream").strip(),
            "content": fm.group(4), "extra": extra}

UPLOAD_MATRIX = [
    (".pdf", "application/pdf"), (".zip", "application/zip"),
    (".xml", "application/xml"), (".xml", "text/xml"),
    (".svg", "image/svg+xml"), (".html", "text/html"),
    (".png", "image/png"), (".php", "application/x-httpd-php"),
    (".exe", "application/octet-stream"), ("", "application/octet-stream"),
    (".pdf.xml", "application/xml"), (".xml.pdf", "application/pdf"), (".pDf", "application/pdf"),
]

def run_upload(S, url, hdrs, up, timeout):
    field, fn0, ct0, content, extra = up["field"], up["filename"], up["ct"], up["content"], up["extra"]
    stem = fn0.rsplit(".", 1)[0] or "file"
    extra = {k: v for k, v in extra.items() if k != field}

    def shoot(fn, ct, data):
        rid = next_id()
        try:
            r = S.post(url, headers=hdrs, files={field: (fn, data.encode() if isinstance(data, str) else data, ct)},
                       data=extra or None, timeout=timeout, verify=False, allow_redirects=False)
            log_xchg(rid, r)
            return (r.status_code, len(r.content), r.headers.get("Content-Type", "").split(";")[0], "", r.text[:4000], rid)
        except Exception as e:
            log_err(rid, "POST", url, e)
            return ("ERR", type(e).__name__, "", "", "", rid)

    my_print(f"{C.DIM}upload: поле='{field}', файл='{fn0}' ({ct0}), прочие поля: {list(extra) or '—'}{C.RESET}")
    my_print(f"\n{C.CYAN}[baseline]{C.RESET}")
    base = shoot(fn0, ct0, content)
    my_print(up_row(fn0, ct0, base, None))

    my_print(f"\n{C.CYAN}[расширение × content-type части]{C.RESET}")
    for ext, ct in UPLOAD_MATRIX:
        my_print(up_row(stem + ext, ct, shoot(stem + ext, ct, content), base))

    my_print(f"\n{C.CYAN}[filename-трюки]{C.RESET}")
    for fn in (f"../../{stem}.pdf", f"{stem}.pdf.", f"{stem}.pdf ", f"{stem}%2ephp", f"{stem}.PDF"):
        my_print(up_row(fn, ct0, shoot(fn, ct0, content), base))

    my_print(f"\n{C.CYAN}[контент-пробы (спец-парсеры)]{C.RESET}")
    for fn, ct, data in (
        (stem + ".xml", "application/xml", '<?xml version="1.0"?><root><p>zqX</p></root>'),
        (stem + ".svg", "image/svg+xml", '<svg xmlns="http://www.w3.org/2000/svg"><text>zqS</text></svg>'),
        (stem + ".html", "text/html", "<html><body>zqH</body></html>")):
        my_print(up_row(fn, ct, shoot(fn, ct, data), base))
    my_print(f"\n{C.DIM}зелёный=2xx(принят) · [base→N]=особый обработчик/фильтр — кандидат{C.RESET}\n")

def up_row(fn, ct, sig, base):
    status, rlen, rct, _, body, rid = sig
    color = C.GRAY
    if status == "ERR":
        color, rlen = C.RED, "-"
    elif isinstance(status, int):
        if 200 <= status < 300: color = C.GREEN
        elif 400 <= status < 500: color = C.YEL
        elif status >= 500: color = C.RED
    cls = "err" if status == "ERR" else classify(body)
    clsd = f"{C.DIM}cls=base{C.RESET}" if cls == "base" else f"{C.CYAN}cls={cls}{C.RESET}"
    return f"  {C.DIM}{rid}{C.RESET} {color}{str(status):<5}{C.RESET} {fn:<18} {C.DIM}{ct:<26} len={str(rlen):<6}{C.RESET} {clsd}"


# ── main ──────────────────────────────────────────────────────────
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("reqfile")
    ap.add_argument("--http", action="store_true", help="схема http (по умолчанию https)")
    ap.add_argument("--unique", action="store_true", help="свежие уникальные значения на каждый запрос (для stateful create)")
    ap.add_argument("--proxy", metavar="URL", help="проксировать всё через Burp/SOCKS: http://127.0.0.1:8080 или socks5://127.0.0.1:1080")
    ap.add_argument("--log", metavar="FILE", help="писать полные req/resp в файл (append); id проверки — слева в CLI")
    ap.add_argument("--timeout", type=int, default=10)
    args = ap.parse_args()

    global LOGFH
    if args.log:
        LOGFH = open(args.log, "a", encoding="utf-8")
        LOGFH.write(f"\n########## reqmutator run {_RUN} :: {args.reqfile} ##########\n")

    method0, path, headers, body = parse_request(open(args.reqfile, encoding="utf-8", errors="replace").read())
    host = next((v for k, v in headers.items() if k.lower() == "host"), None)
    if not host:
        my_print(f"{C.RED}[!] нет заголовка Host{C.RESET}"); sys.exit(1)
    pr = urlparse(f"{'http' if args.http else 'https'}://{host}{path}")
    base_url = urlunparse((pr.scheme, pr.netloc, pr.path, "", "", ""))
    orig_query = dict(parse_qsl(pr.query, keep_blank_values=True))
    hdrs = base_headers(headers)
    S = requests.Session()
    S.trust_env = False                      # игнорируем системные *_proxy, используем только --proxy
    if args.proxy:
        S.proxies = {"http": args.proxy, "https": args.proxy}
    orig_ct = next((v for k, v in headers.items() if k.lower() == "content-type"), None)
    bm = method0 if method0 in ("POST", "PUT", "PATCH") else "POST"

    my_print(f"\n{C.DIM}{'─'*76}{C.RESET}")
    my_print(f"{C.BOLD}reqmutator v3{C.RESET}  {method0} {base_url}" + (f"  {C.DIM}via {args.proxy}{C.RESET}" if args.proxy else ""))
    if args.log:
        my_print(f"{C.DIM}лог: {args.log} (run {_RUN}; ищи по id слева){C.RESET}")

    up = parse_multipart_file(body, orig_ct or "")
    if up:
        my_print(f"{C.BOLD}режим: upload{C.RESET}")
        my_print(f"{C.DIM}{'─'*76}{C.RESET}\n")
        run_upload(S, base_url, hdrs, up, args.timeout)
        return

    src, data = parse_body(headers, body, path)
    gen = lambda: tag_values(data, uniq=args.unique)
    cdata, cmap = gen()
    leaves = flatten(cdata)
    my_print(f"{C.DIM}данные: источник={src}, листьев={len(leaves)}: {', '.join(k for k,_ in leaves) or '—'}{C.RESET}")
    my_print(f"{C.DIM}cls — класс ответа (base=как baseline, bN=иной) · refl=значение отразилось · {'unique' if args.unique else 'значения оригинальные (dup-оракул)'}{C.RESET}")
    my_print(f"{C.DIM}{'─'*76}{C.RESET}\n")

    def fresh():
        nonlocal cdata, cmap
        if args.unique:
            cdata, cmap = gen()

    def R(method, where, reqct, sig):          # печать строки с учётом свежести cmap
        my_print(row(method, where, reqct, sig, baseline, cmap))

    # baseline: при --unique на stateful-create берём свежее уникальное тело (иначе дубль → ложный baseline)
    if args.unique and isinstance(data, (dict, list)) and data:
        fresh(); _bct, _bd = enc_json(cdata)
        baseline = send(S, bm, base_url, hdrs, data=_bd, ctype=_bct, timeout=args.timeout)
    else:
        baseline = send(S, method0, base_url, hdrs, params=orig_query or None,
                        data=(body if body.strip() else None), ctype=orig_ct, timeout=args.timeout)
    my_print(f"{C.CYAN}[baseline]{C.RESET}")
    my_print(row(method0, "orig", orig_ct or "—", baseline, None))

    my_print(f"\n{C.CYAN}[content-type × метод]{C.RESET}  {C.DIM}(исходный query сохраняется){C.RESET}")
    for m in ("POST", "PUT", "PATCH"):
        for enc in ENCODERS.values():
            fresh(); ct, d = enc(cdata)
            R(m, "body", ct, send(S, m, base_url, hdrs, params=orig_query or None, data=d, ctype=ct, timeout=args.timeout))

    my_print(f"\n{C.CYAN}[методы без тела / placement]{C.RESET}")
    for m in ("GET", "DELETE", "OPTIONS", "HEAD"):
        fresh(); sig = send(S, m, base_url, hdrs, params=dict(flatten(cdata)) or None, timeout=args.timeout)
        extra = f"  {C.BLUE}Allow:{sig[3]}{C.RESET}" if sig[3] else ""
        my_print(row(m, "query", "—", sig, baseline, cmap) + extra)
    fresh(); ct, d = enc_json(cdata)
    R("GET", "body", ct, send(S, "GET", base_url, hdrs, data=d, ctype=ct, timeout=args.timeout))

    if orig_query:
        my_print(f"\n{C.CYAN}[query ↔ body микс]{C.RESET}  {C.DIM}(для запросов, где есть и query, и тело){C.RESET}")
        fresh(); merged = {**orig_query, **cdata} if isinstance(cdata, dict) else orig_query
        R(bm, "merge→body", "application/json", send(S, bm, base_url, hdrs, data=json.dumps(merged), ctype="application/json", timeout=args.timeout))
        fresh(); R(bm, "merge→query", "—", send(S, bm, base_url, hdrs, params={**orig_query, **dict(flatten(cdata))}, timeout=args.timeout))

    my_print(f"\n{C.CYAN}[method-override: заголовок и _method]{C.RESET}")
    for mo in ("PUT", "PATCH", "DELETE"):
        fresh(); ct, d = enc_json(cdata)
        R("POST", "hdr→" + mo, ct, send(S, "POST", base_url, {**hdrs, "X-HTTP-Method-Override": mo}, data=d, ctype=ct, timeout=args.timeout))
        fresh()
        R("POST", "_method=" + mo, "—", send(S, "POST", base_url, hdrs, params={"_method": mo}, data=dict(flatten(cdata)), timeout=args.timeout))

    if isinstance(data, dict) and data:
        my_print(f"\n{C.CYAN}[структурный коэрсинг]{C.RESET}")
        fresh(); R(bm, "json-arr", "application/json", send(S, bm, base_url, hdrs, data=json.dumps({k: [v] for k, v in cdata.items()}), ctype="application/json", timeout=args.timeout))
        fresh(); R(bm, "json-obj", "application/json", send(S, bm, base_url, hdrs, data=json.dumps({k: {"0": v} for k, v in cdata.items()}), ctype="application/json", timeout=args.timeout))
        fresh(); R(bm, "form-hpp", "application/x-www-form-urlencoded", send(S, bm, base_url, hdrs, data=urlencode([(k, str(v)) for k, v in flatten(cdata)] * 2), ctype="application/x-www-form-urlencoded", timeout=args.timeout))
        fresh(); R(bm, "form-brkt", "application/x-www-form-urlencoded", send(S, bm, base_url, hdrs, data=urlencode([(k + "[]", str(v)) for k, v in flatten(cdata)]), ctype="application/x-www-form-urlencoded", timeout=args.timeout))

    my_print(f"\n{C.CYAN}[CT header-switch / charset / sniffing]{C.RESET}")
    if body.strip():
        for ct in ("application/xml", "text/plain", "application/x-www-form-urlencoded", None):
            R(method0, "as-is", ct or "(none)", send(S, method0, base_url, hdrs, data=body, ctype=ct, timeout=args.timeout))
    if src == "json":
        fresh()
        for cs in ("utf-7", "utf-16"):
            ct = f"application/json; charset={cs}"
            R(bm, "charset", ct, send(S, bm, base_url, hdrs, data=enc_json(cdata)[1], ctype=ct, timeout=args.timeout))

    if src == "json" and isinstance(data, dict) and data:
        my_print(f"\n{C.CYAN}[JSON parser-дифф]{C.RESET}")
        fresh(); k0 = next(iter(cdata))
        dup = "{" + ",".join(f'"{k}":{json.dumps(v)}' for k, v in cdata.items()) + f',"{k0}":"__DUP__"}}'
        R(bm, "json-dup", "application/json", send(S, bm, base_url, hdrs, data=dup, ctype="application/json", timeout=args.timeout))
        fresh(); casev = json.dumps({str(k).capitalize(): v for k, v in cdata.items()})
        R(bm, "json-case", "application/json", send(S, bm, base_url, hdrs, data=casev, ctype="application/json", timeout=args.timeout))

    if src in ("xml",) or (isinstance(data, dict) and data):
        my_print(f"\n{C.CYAN}[XML-структурные пробы (структура, не XXE)]{C.RESET}")
        fresh(); _, xmlbody = enc_xml(cdata)
        variants = {
            "plain": xmlbody,
            "doctype": xmlbody.replace("?>", "?><!DOCTYPE root>", 1),
            "namespace": xmlbody.replace("<root>", '<root xmlns:x="http://x">', 1) if "<root>" in xmlbody else xmlbody,
            "cdata": re.sub(r">([^<]+)<", r"><![CDATA[\1]]><", xmlbody, count=1),
        }
        for name, xb in variants.items():
            R(bm, "xml-" + name, "application/xml", send(S, bm, base_url, hdrs, data=xb, ctype="application/xml", timeout=args.timeout))

    if isinstance(data, dict):
        my_print(f"\n{C.CYAN}[mass-assignment проба (по одному ключу, типизированно)]{C.RESET}")
        bbody = (baseline[4] or "").lower()
        for pk, pv in (("role", "admin"), ("isAdmin", True), ("admin", True),
                       ("verified", True), ("isActive", True), ("id", 999999)):
            fresh()
            sig = send(S, bm, base_url, hdrs, data=json.dumps({**cdata, pk: pv}), ctype="application/json", timeout=args.timeout)
            body = (sig[4] or "").lower()
            key_in = f'"{pk.lower()}"' in body
            base_has = f'"{pk.lower()}"' in bbody
            # забиндилось: ключ появился (новое поле) ИЛИ значение изменилось против baseline
            bound = key_in and ((not base_has) or (str(pv).lower() in body and str(pv).lower() not in bbody))
            my_print(row(bm, f"{pk}={pv}", "application/json", sig, baseline) + (f" {C.RED}BOUND{C.RESET}" if bound else ""))

    my_print(f"\n{C.DIM}cls=base — ответ как у baseline · cls=bN — ИНОЙ ответ (кандидат: иная структура принята/распарсена) · refl=значение отразилось · BOUND=поле забиндилось{C.RESET}\n")


if __name__ == "__main__":
    main()
