#!/usr/bin/env python3
"""
Fetch Clash/V2Ray subscription from FastLink (xboard) APK.

Usage:
    # Create .env file:
    cat > .env << 'EOF'
    FL_EMAIL=your@email.com
    FL_PASSWORD=yourpassword
    # Optional: upload subscriptions to a GitHub Gist
    GIST_PAT=ghp_xxxxxxxxxxxxxxxxxxxx
    GIST_LINK=/username/27985832ffb1d6566cf70fc06d0af7d5
    # Optional: prefix for gist filenames (e.g. abc → abc_clash, abc_v2ray)
    FILE_PREFIX=abc
    EOF

    # Full run (parse APK + fetch subscription):
    python3 fetch_sub.py /path/to/flapp.apk
    python3 fetch_sub.py /path/to/flapp.apk --env /path/to/.env
    python3 fetch_sub.py /path/to/flapp.apk --out-dir ./output
    python3 fetch_sub.py /path/to/flapp.apk --no-gist   # skip gist upload

    # Update subscription only (skip APK parsing, reuse cached config):
    python3 fetch_sub.py --update-sub
    python3 fetch_sub.py --update-sub --cache-file /path/to/.apk_cache.json

Reads credentials from .env file (FL_EMAIL, FL_PASSWORD).
Optionally uploads to a GitHub Gist (GIST_PAT, GIST_LINK).
Supports xboardV1 (XOR), xboardV2 (AES-256-CBC), xboardV3 (base64).
"""

import argparse
import base64
import json
import os
import re
import sys
import urllib.parse
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import dns.resolver
import requests
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad
from urllib3.util.connection import create_connection as _orig_create_connection

# ── Encryption keys (extracted from the app) ──────────────────────────

AES256_KEY = b"X#9kL$mN2pQ!rS4tU@vW6xY*zB8cD0eF"
AES256_IV = b"A!tL@s#I$v%2^0&2"

XOR_KEY = "fujreibd157538ljgsawjn"

DEFAULT_CACHE_FILE = ".apk_cache.json"

DEFAULT_UA = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"

CDN_URL_PATTERNS = {
    "xboardV1": "/apex/config.json",
    "xboardV2": "/oss/",
    "xboardV3": ".json",
}

URL_REGEX = re.compile(r"https?://[a-zA-Z0-9./?&=_\-:%]+")

DEFAULT_DNS_SERVERS = ["223.5.5.5", "119.29.29.29"]

_dns_cache: Dict[str, str] = {}


def _dns_resolve(hostname: str, dns_servers: Optional[List[str]] = None) -> str:
    if hostname in _dns_cache:
        return _dns_cache[hostname]
    servers = dns_servers or DEFAULT_DNS_SERVERS
    for srv in servers:
        try:
            resolver = dns.resolver.Resolver()
            resolver.nameservers = [srv]
            resolver.lifetime = 8
            answers = resolver.resolve(hostname, "A")
            ip = answers[0].to_text()
            _dns_cache[hostname] = ip
            return ip
        except Exception:
            continue
    try:
        import socket
        ip = socket.getaddrinfo(hostname, None, socket.AF_INET, socket.SOCK_STREAM)[0][4][0]
        _dns_cache[hostname] = ip
        return ip
    except Exception as exc:
        raise RuntimeError(f"Cannot resolve {hostname} via any DNS server: {exc}")


def _patch_urllib3_dns(dns_servers: Optional[List[str]] = None):
    def patched_create_connection(address, *args, **kwargs):
        hostname, port = address
        if hostname and not _is_ip(hostname):
            try:
                ip = _dns_resolve(hostname, dns_servers)
                address = (ip, port)
            except Exception:
                pass
        return _orig_create_connection(address, *args, **kwargs)

    import urllib3.util.connection
    urllib3.util.connection.create_connection = patched_create_connection

    import urllib3.connection
    if hasattr(urllib3.connection, "create_connection"):
        urllib3.connection.create_connection = patched_create_connection


def _is_ip(s: str) -> bool:
    parts = s.split(".")
    if len(parts) != 4:
        return False
    return all(p.isdigit() and 0 <= int(p) <= 255 for p in parts)


def _patch_requests_sni():
    from requests.adapters import HTTPAdapter
    _orig_init_poolmanager = HTTPAdapter.init_poolmanager

    def patched_init_poolmanager(self, *args, **kwargs):
        kwargs.setdefault("server_hostname", None)
        return _orig_init_poolmanager(self, *args, **kwargs)

    HTTPAdapter.init_poolmanager = patched_init_poolmanager


# ── Crypto ──────────────────────────────────────────────────────────────


def decrypt_aes256_cbc(ct_b64: str) -> Dict[str, Any]:
    ct = base64.b64decode(ct_b64)
    cipher = AES.new(AES256_KEY, AES.MODE_CBC, AES256_IV)
    pt = unpad(cipher.decrypt(ct), AES.block_size)
    return json.loads(pt.decode("utf-8"))


def decrypt_xor(ct_b64: str) -> Dict[str, Any]:
    decoded = base64.b64decode(ct_b64)
    key_bytes = XOR_KEY.encode()
    key_len = len(key_bytes)
    decrypted = bytes(b ^ key_bytes[i % key_len] for i, b in enumerate(decoded))
    return json.loads(decrypted.decode())


def decode_base64_or_json(text: str) -> Dict[str, Any]:
    if "{" in text:
        return json.loads(text)
    decoded = base64.b64decode(text)
    return json.loads(decoded.decode("utf-8"))


DECRYPTORS = {
    "xboardV1": decrypt_xor,
    "xboardV2": decrypt_aes256_cbc,
    "xboardV3": decode_base64_or_json,
}


# ── APK string extraction ─────────────────────────────────────────────


def extract_strings(data: bytes, min_len: int = 4) -> List[str]:
    result: List[str] = []
    buf = bytearray()
    for b in data:
        if 32 <= b <= 126:
            buf.append(b)
        else:
            if len(buf) >= min_len:
                result.append(buf.decode(errors="ignore"))
            buf = bytearray()
    if len(buf) >= min_len:
        result.append(buf.decode(errors="ignore"))
    return result


def extract_dns_from_apk(apk_path: str) -> List[str]:
    dns_servers: List[str] = []
    dat_paths = [
        "assets/flutter_assets/assets/data/r.dat",
        "assets/flutter_assets/assets/data/c.dat",
    ]
    ip_re = re.compile(r"^\s*-\s*(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})")
    doh_re = re.compile(r"^\s*-\s*(https?://[^\s]+dns-query)")

    with zipfile.ZipFile(apk_path, "r") as z:
        for dp in dat_paths:
            if dp not in z.namelist():
                continue
            try:
                raw = z.read(dp)
                ct = base64.b64decode(raw, validate=False)
                cipher = AES.new(AES256_KEY, AES.MODE_CBC, AES256_IV)
                pt = unpad(cipher.decrypt(ct), AES.block_size)
                text = pt.decode("utf-8", errors="replace")
            except Exception:
                continue

            for line in text.split("\n"):
                m = ip_re.match(line)
                if m:
                    ip = m.group(1)
                    if ip not in dns_servers:
                        dns_servers.append(ip)
                m2 = doh_re.match(line)
                if m2:
                    url = m2.group(1)
                    if url not in dns_servers:
                        dns_servers.append(url)

    return dns_servers


def _test_url(url: str, timeout: int = 8) -> bool:
    try:
        r = requests.head(url, headers={"User-Agent": DEFAULT_UA}, timeout=timeout, allow_redirects=True)
        if 200 <= r.status_code < 400:
            return True
    except requests.RequestException:
        pass
    try:
        r = requests.get(url, headers={"User-Agent": DEFAULT_UA}, timeout=timeout, stream=True)
        return 200 <= r.status_code < 400
    except requests.RequestException:
        return False


def find_config_urls(apk_path: str) -> Dict[str, List[str]]:
    so_paths = ["lib/arm64-v8a/libapp.so", "lib/x86_64/libapp.so", "lib/armeabi-v7a/libapp.so"]

    with zipfile.ZipFile(apk_path, "r") as z:
        for so_path in so_paths:
            if so_path in z.namelist():
                data = z.read(so_path)
                break
        else:
            raise FileNotFoundError(f"No libapp.so found in APK (tried {so_paths})")

    strings = extract_strings(data)
    result: Dict[str, List[str]] = {"xboardV1": [], "xboardV2": [], "xboardV3": []}

    for s in strings:
        for u in URL_REGEX.findall(s):
            if CDN_URL_PATTERNS["xboardV1"] in u and u not in result["xboardV1"]:
                result["xboardV1"].append(u)
            elif CDN_URL_PATTERNS["xboardV2"] in u and u not in result["xboardV2"]:
                result["xboardV2"].append(u)
            elif (
                CDN_URL_PATTERNS["xboardV3"] in u
                and "update.json" not in u
                and u not in result["xboardV3"]
            ):
                result["xboardV3"].append(u)

    return result


# ── Config download + decrypt ──────────────────────────────────────────


def fetch_app_config(config_urls: Dict[str, List[str]]) -> Tuple[Dict[str, Any], str, str]:
    for plat, urls in config_urls.items():
        for url in urls:
            if not _test_url(url):
                continue
            try:
                resp = requests.get(url, headers={"User-Agent": DEFAULT_UA}, timeout=15)
                if resp.status_code != 200:
                    continue
                decrypt_fn = DECRYPTORS[plat]
                app_data = decrypt_fn(resp.text.strip())
                app_name = url.split("/")[-1] if plat == "xboardV2" else DEFAULT_UA
                return app_data, app_name, plat
            except Exception as exc:
                print(f"  [warn] {plat} config from {url} failed: {exc}", file=sys.stderr)
                continue
    raise RuntimeError("Could not fetch/decrypt app config from any CDN URL")


def build_headers_and_urls(app_data: Dict, app_name: str, plat: str) -> Tuple[str, str, Dict[str, str]]:
    headers = {"User-Agent": app_name}
    base_url = sub_url = ""

    if plat == "xboardV1":
        base_url = app_data["domains"][0]
        sub_url = app_data["domains"][0]
    elif plat == "xboardV2":
        for item in app_data.get("customHeaders", []):
            if "key" in item and "value" in item:
                headers[item["key"]] = item["value"]
        base_url = app_data["apiSettings"]["urls"][0]["url"]
        sub_url = app_data["apiSettings"]["subscriptionUrls"][0]
    elif plat == "xboardV3":
        base_url = app_data["hosts"][0]
        sub_url = app_data["hosts"][0]

    return base_url.rstrip("/"), sub_url.rstrip("/"), headers


# ── Login + subscribe ─────────────────────────────────────────────────


def login(session: requests.Session, base_url: str, email: str, password: str, headers: Dict, plat: str) -> Dict:
    login_headers = {**headers, "Content-Type": "application/json", "accept": "application/json"}

    payload = {"email": email, "password": password}

    if plat in ("xboardV1", "xboardV2"):
        url = f"{base_url}/api/v1/passport/auth/login"
        resp = session.post(url, json=payload, headers=login_headers, timeout=20)
    elif plat == "xboardV3":
        login_headers["Content-Type"] = "application/x-www-form-urlencoded"
        login_headers.pop("accept", None)
        url = f"{base_url}/passport/auth/login"
        resp = session.post(url, data=payload, headers=login_headers, timeout=20)
        if resp.status_code == 404:
            url = f"{base_url}/api/v1/passport/auth/login"
            resp = session.post(url, data=payload, headers=login_headers, timeout=20)
    else:
        raise RuntimeError(f"Unsupported platform: {plat}")

    if resp.status_code == 200:
        data = resp.json()
        if data.get("status") != "success":
            raise RuntimeError(f"Login failed: {data.get('message', data)}")
        return data["data"]
    elif resp.status_code in (401, 400, 422):
        raise RuntimeError(f"Login failed: {resp.json().get('message', resp.text)}")
    else:
        raise RuntimeError(f"Login HTTP {resp.status_code}: {resp.text[:200]}")


def fetch_subscription(
    session: requests.Session,
    base_url: str,
    sub_url: str,
    login_data: Dict,
    headers: Dict,
    plat: str,
    flag: str = "meta",
) -> Tuple[str, str]:
    token = login_data["token"]
    params = {"flag": flag, "token": token}
    sub_headers = {k: v for k, v in headers.items()}
    clash_url = ""
    v2ray_url = ""

    if plat == "xboardV1":
        auth_header = {"authorization": login_data["auth_data"], "Content-Type": "application/json"}
        info_resp = session.get(f"{base_url}/api/v1/user/getSubscribe", headers={**sub_headers, **auth_header}, timeout=20)
        sub_url = info_resp.json()["data"]["subscribe_url"]
        resp = session.get(sub_url, headers=sub_headers, params=params, timeout=20)
    elif plat == "xboardV2":
        resp = session.get(f"{sub_url}/api/v1/client/subscribe", headers=sub_headers, params=params, timeout=20)
    elif plat == "xboardV3":
        auth_header = {"authorization": login_data["auth_data"]}
        info_resp = session.get(f"{base_url}/user/getSubscribe", headers={**sub_headers, **auth_header}, timeout=20)
        sub_url = info_resp.json()["data"]["subscribe_url"]
        for skip in ("Content-Type", "Accept-Encoding", "Accept", "Connection"):
            sub_headers.pop(skip, None)
        resp = session.get(sub_url, headers=sub_headers, params=params, timeout=20)
    else:
        raise RuntimeError(f"Unsupported platform: {plat}")

    if resp.status_code != 200:
        raise RuntimeError(f"Subscription fetch HTTP {resp.status_code}: {resp.text[:200]}")

    clash_url = resp.request.url
    v2ray_url = clash_url.replace("flag=meta", "flag=v2ray") if "flag=meta" in clash_url else clash_url
    return resp.text, clash_url, v2ray_url


def try_fetch_with_fallbacks(base_url: str, sub_url: str, app_data: Dict, app_name: str, plat: str, email: str, password: str) -> Tuple[str, str, str, Dict[str, str]]:
    urls = [base_url]
    sub_urls = [sub_url]

    if plat == "xboardV2":
        api_settings = app_data.get("apiSettings", {})
        urls = [u["url"].rstrip("/") for u in api_settings.get("urls", []) if u.get("url")]
        sub_urls = [u.rstrip("/") for u in api_settings.get("subscriptionUrls", []) if u]

    last_err = None
    for bu in urls:
        for su in sub_urls:
            _, _, h = build_headers_and_urls(app_data, app_name, plat)
            try:
                with requests.Session() as sess:
                    ld = login(sess, bu, email, password, h, plat)
                    sub_text, clash_url, v2ray_url = fetch_subscription(sess, bu, su, ld, h, plat)
                    return sub_text, clash_url, v2ray_url, h
            except Exception as exc:
                last_err = exc
                print(f"  [warn] {bu} + {su} failed: {exc}", file=sys.stderr)
                continue

    raise RuntimeError(f"All API/subscription URL combinations failed: {last_err}")


# ── Gist upload ────────────────────────────────────────────────────────


def upload_to_gist(meta_content: str, v2ray_content: str, env: Dict[str, str]) -> Optional[str]:
    """Upload meta (clash) and v2ray subscription content to a GitHub Gist.

    Reads GIST_PAT (personal access token with `gist` scope) and GIST_LINK
    from os.environ first, then from the .env mapping. GIST_LINK can be:
      - a full URL:        https://gist.github.com/user/27985832ffb1d6566cf70fc06d0af7d5
      - a path with slash: /user/27985832ffb1d6566cf70fc06d0af7d5
      - a path no slash:   user/27985832ffb1d6566cf70fc06d0af7d5
      - or just the id:    27985832ffb1d6566cf70fc06d0af7d5

    Returns the gist's html_url on success, or None when the env vars are
    not set (caller decides whether to warn). Raises on HTTP errors.
    """
    gist_pat = os.environ.get("GIST_PAT") or env.get("GIST_PAT")
    gist_link = os.environ.get("GIST_LINK") or env.get("GIST_LINK")
    file_prefix = os.environ.get("FILE_PREFIX") or env.get("FILE_PREFIX") or ""

    if not gist_pat or not gist_link:
        return None

    # Extract gist id from URL/path/id
    gist_id = gist_link.strip().rstrip("/").split("/")[-1]
    if not gist_id:
        raise RuntimeError(f"Could not parse gist id from GIST_LINK={gist_link!r}")

    clash_name = f"{file_prefix}_clash" if file_prefix else "meta"
    v2ray_name = f"{file_prefix}_v2ray" if file_prefix else "v2ray"

    api_url = f"https://api.github.com/gists/{gist_id}"
    headers = {
        "Authorization": f"Bearer {gist_pat}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "fetch_sub.py",
    }
    payload = {
        "files": {
            clash_name: {"content": meta_content},
            v2ray_name: {"content": v2ray_content},
        }
    }

    resp = requests.patch(api_url, headers=headers, json=payload, timeout=30)
    if resp.status_code != 200:
        raise RuntimeError(f"Gist upload HTTP {resp.status_code}: {resp.text[:300]}")
    return resp.json().get("html_url", f"https://gist.github.com/{gist_id}")


# ── Main ───────────────────────────────────────────────────────────────


def save_cache(cache_path: str, config_urls: Dict[str, List[str]], app_data: Dict[str, Any],
               app_name: str, plat: str, base_url: str, sub_url: str, headers: Dict[str, str],
               dns_servers: Optional[List[str]] = None) -> None:
    cache = {
        "config_urls": config_urls,
        "app_data": app_data,
        "app_name": app_name,
        "plat": plat,
        "base_url": base_url,
        "sub_url": sub_url,
        "headers": headers,
        "dns_servers": dns_servers or DEFAULT_DNS_SERVERS,
    }
    Path(cache_path).write_text(json.dumps(cache, ensure_ascii=False, indent=2), encoding="utf-8")


def load_cache(cache_path: str) -> Dict[str, Any]:
    p = Path(cache_path)
    if not p.is_file():
        raise FileNotFoundError(f"Cache file not found: {cache_path}")
    return json.loads(p.read_text(encoding="utf-8"))


def load_env(env_path: str) -> Dict[str, str]:
    env: Dict[str, str] = {}
    with open(env_path) as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if "=" in line:
                k, v = line.split("=", 1)
                env[k.strip()] = v.strip().strip("\"'")
    return env


def main():
    parser = argparse.ArgumentParser(description="Fetch Clash/V2Ray subscription from FastLink APK")
    parser.add_argument("apk", nargs="?", help="Path to the APK file (not needed with --update-sub)")
    parser.add_argument("--env", default=".env", help="Path to .env file (default: .env)")
    parser.add_argument("--out-dir", default=".", help="Directory to save subscription files (default: .)")
    parser.add_argument("--clash-file", default="clash_sub.yaml", help="Output filename for clash sub (default: clash_sub.yaml)")
    parser.add_argument("--v2ray-file", default="v2ray_sub.txt", help="Output filename for v2ray sub (default: v2ray_sub.txt)")
    parser.add_argument("--no-gist", action="store_true", help="Skip uploading subscriptions to GitHub Gist")
    parser.add_argument("--update-sub", action="store_true", help="Only update subscription using cached config (skip APK parsing)")
    parser.add_argument("--cache-file", default=DEFAULT_CACHE_FILE, help=f"Cache file path (default: {DEFAULT_CACHE_FILE})")
    args = parser.parse_args()

    if not args.update_sub and not args.apk:
        parser.error("APK path is required unless --update-sub is specified")

    env = load_env(args.env)
    email = os.environ.get("FL_EMAIL") or env.get("FL_EMAIL")
    password = os.environ.get("FL_PASSWORD") or env.get("FL_PASSWORD")
    if not email or not password:
        print("Error: FL_EMAIL and FL_PASSWORD must be set in .env or environment", file=sys.stderr)
        sys.exit(1)

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    if args.update_sub:
        print("[0/2] Loading cached config ...")
        try:
            cache = load_cache(args.cache_file)
        except FileNotFoundError as exc:
            print(f"Error: {exc}. Run with APK first to create the cache.", file=sys.stderr)
            sys.exit(1)
        app_data = cache["app_data"]
        app_name = cache["app_name"]
        plat = cache["plat"]
        base_url = cache["base_url"]
        sub_url = cache["sub_url"]
        headers = cache["headers"]
        dns_servers = cache.get("dns_servers", DEFAULT_DNS_SERVERS)
        print(f"  Platform: {plat}")
        print(f"  API base: {base_url}")
        print(f"  Sub base: {sub_url}")
        print(f"  DNS: {dns_servers}")
    else:
        apk_path = args.apk
        if not os.path.isfile(apk_path):
            print(f"Error: APK not found: {apk_path}", file=sys.stderr)
            sys.exit(1)

        print("[1/4] Extracting config URLs from APK ...")
        config_urls = find_config_urls(apk_path)
        for plat_name, urls in config_urls.items():
            if urls:
                print(f"  {plat_name}: {len(urls)} URL(s) found")
                for u in urls:
                    print(f"    - {u}")

        print("  Extracting DNS servers from APK ...")
        dns_servers = extract_dns_from_apk(apk_path)
        if dns_servers:
            print(f"  DNS servers: {dns_servers}")
        else:
            dns_servers = DEFAULT_DNS_SERVERS
            print(f"  DNS servers: {dns_servers} (default)")

        _patch_urllib3_dns(dns_servers)

        print("[2/4] Downloading & decrypting app config ...")
        app_data, app_name, plat = fetch_app_config(config_urls)
        print(f"  Platform: {plat}")
        print(f"  App name: {app_name}")

        base_url, sub_url, headers = build_headers_and_urls(app_data, app_name, plat)
        print(f"  API base: {base_url}")
        print(f"  Sub base: {sub_url}")
        print(f"  Headers:  {list(headers.keys())}")

        save_cache(args.cache_file, config_urls, app_data, app_name, plat, base_url, sub_url, headers, dns_servers)
        print(f"  Cache saved: {args.cache_file}")

    if args.update_sub:
        _patch_urllib3_dns(dns_servers)

    if args.update_sub:
        step_label = "[1/2]"
    else:
        step_label = "[3/4]"
    print(f"{step_label} Logging in ...")
    sub_text, clash_url, v2ray_url, sub_headers = try_fetch_with_fallbacks(base_url, sub_url, app_data, app_name, plat, email, password)
    print(f"  Got subscription ({len(sub_text)} bytes)")

    if args.update_sub:
        step_label = "[2/2]"
    else:
        step_label = "[4/4]"
    print(f"{step_label} Saving subscription files ...")

    clash_path = out_dir / args.clash_file
    clash_path.write_text(sub_text, encoding="utf-8")
    print(f"  Clash: {clash_path}")

    v2ray_links = clash_yaml_to_v2ray_links(sub_text)
    v2ray_path = out_dir / args.v2ray_file
    v2ray_path.write_text("\n".join(v2ray_links), encoding="utf-8")
    print(f"  V2Ray: {v2ray_path} ({len(v2ray_links)} links)")

    header_args = " ".join(f"-H '{k}: {v}'" for k, v in sub_headers.items())

    print("\n=== Subscription URLs ===")
    print(f"  Clash:  {clash_url}")
    print(f"  V2Ray:  {v2ray_url}")
    print(f"\n  NOTE: Custom headers are required (403 without them):")
    print(f"  curl {header_args} '{clash_url}'")
    print(f"  curl {header_args} '{v2ray_url}'")

    if not args.no_gist:
        print("\n[5/5] Uploading to GitHub Gist ...")
        try:
            v2ray_text = "\n".join(v2ray_links)
            gist_url = upload_to_gist(sub_text, v2ray_text, env)
            if gist_url:
                print(f"  Gist updated: {gist_url}")
            else:
                print("  [skip] GIST_PAT and/or GIST_LINK not set")
        except Exception as exc:
            print(f"  [warn] Gist upload failed: {exc}", file=sys.stderr)

    print("Done!")


# ── Clash YAML → V2Ray share links ────────────────────────────────────


def clash_yaml_to_v2ray_links(yaml_text: str) -> List[str]:
    import yaml

    links: List[str] = []
    data = yaml.safe_load(yaml_text)
    proxies = data.get("proxies", [])
    if isinstance(proxies, list):
        for p in proxies:
            if not isinstance(p, dict):
                continue
            link = _proxy_to_share_link(p)
            if link:
                links.append(link)
    return links


def _proxy_to_share_link(p: Dict[str, Any]) -> Optional[str]:
    ptype = p.get("type", "")
    if ptype == "vless":
        return _vless_link(p)
    elif ptype == "vmess":
        return _vmess_link(p)
    elif ptype == "trojan":
        return _trojan_link(p)
    elif ptype == "ss":
        return _ss_link(p)
    return None


def _vless_link(p: Dict) -> str:
    params = []
    params.append(f"type={p.get('network', 'tcp')}")
    params.append(f"security={p.get('tls', False) and 'tls' or 'none'}")
    if p.get("flow"):
        params.append(f"flow={p['flow']}")
    if p.get("servername"):
        params.append(f"sni={p['servername']}")
    if p.get("skip-cert-verify"):
        params.append("allowInsecure=1")
    if p.get("fingerprint"):
        params.append(f"fp={p['fingerprint']}")
    if p.get("reality-opts"):
        pbk = p["reality-opts"].get("public-key", "")
        sid = p["reality-opts"].get("short-id", "")
        if pbk:
            params.append(f"pbk={pbk}")
        if sid:
            params.append(f"sid={sid}")
    if p.get("ws-opts"):
        path = p["ws-opts"].get("path", "")
        host = p["ws-opts"].get("headers", {}).get("Host", "")
        if path:
            params.append(f"path={path}")
        if host:
            params.append(f"host={host}")
    if p.get("grpc-opts"):
        sn = p["grpc-opts"].get("grpc-service-name", "")
        if sn:
            params.append(f"serviceName={sn}")
    fragment = p.get("client-fingerprint") or p.get("fingerprint", "")
    if fragment and "fp=" not in "&".join(params):
        params.append(f"fp={fragment}")

    query = "&".join(params)
    return f"vless://{p['uuid']}@{p['server']}:{p['port']}?{query}#{_encode_name(p.get('name', ''))}"


def _vmess_link(p: Dict) -> str:
    obj = {
        "v": "2",
        "ps": p.get("name", ""),
        "add": p.get("server", ""),
        "port": str(p.get("port", "")),
        "id": p.get("uuid", ""),
        "aid": str(p.get("alterId", 0)),
        "net": p.get("network", "tcp"),
        "type": "none",
        "host": "",
        "path": "",
        "tls": "tls" if p.get("tls") else "",
    }
    if p.get("ws-opts"):
        obj["path"] = p["ws-opts"].get("path", "")
        obj["host"] = p["ws-opts"].get("headers", {}).get("Host", "")
    if p.get("servername"):
        obj["sni"] = p["servername"]
    return "vmess://" + base64.b64encode(json.dumps(obj).encode()).decode()


def _trojan_link(p: Dict) -> str:
    params = []
    if p.get("sni"):
        params.append(f"sni={p['sni']}")
    if p.get("skip-cert-verify"):
        params.append("allowInsecure=1")
    if p.get("type") and p["type"] != "trojan":
        params.append(f"type={p.get('network', 'tcp')}")
    query = "&".join(params)
    return f"trojan://{p['password']}@{p['server']}:{p['port']}?{query}#{_encode_name(p.get('name', ''))}"


def _ss_link(p: Dict) -> str:
    cipher = p.get("cipher", "aes-256-gcm")
    userinfo = base64.b64encode(f"{cipher}:{p['password']}".encode()).decode()
    return f"ss://{userinfo}@{p['server']}:{p['port']}#{_encode_name(p.get('name', ''))}"


def _encode_name(name: str) -> str:
    return requests.utils.quote(name) if name else ""


if __name__ == "__main__":
    main()
