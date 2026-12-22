"""CCTV / DVR / NVR auto-check: ISAPI (Hikvision), ONVIF, RTSP probe.

Asks for: camera/NVR admin username+password (memory only), targets
auto-filled from scan (RTSP 554 / CCTV category). Read-only device-info
queries; never tries default credentials, never pulls video.
"""
import hashlib, re, socket
from .base import (http_request, parse_targets, result, tcp_open)

GROUP = {
    "id": "cctv", "title": "CCTV / DVR / NVR — admin login",
    "asks": "Camera/NVR admin username + password (memory only). Targets "
            "auto-fill from the scan (RTSP/CCTV). Read-only device-info "
            "only — no video is pulled, no default passwords are tried.",
    "fields": [
        {"key": "targets", "label": "Camera/NVR IPs (blank = auto from scan)"},
        {"key": "username", "label": "CCTV admin username"},
        {"key": "password", "label": "CCTV admin password", "secret": True},
        {"key": "user_subnet",
         "label": "Office user subnet e.g. 192.168.13.0/24 (isolation check)"},
    ],
    "unlocks": ["default_pw", "cctv.cctv-vlan", "cctv.firmware",
                "cctv.cloud"],
}

DEFAULT_PAIRS = {("admin", "admin"), ("admin", "12345"),
                 ("admin", "123456"), ("admin", "password"),
                 ("root", "root"), ("admin", "")}


def _digest_header(user, password, method, uri, challenge):
    def grab(k):
        m = re.search(k + r'="?([^",]+)"?', challenge)
        return m.group(1) if m else ""
    realm, nonce, qop = grab("realm"), grab("nonce"), grab("qop")
    ha1 = hashlib.md5(f"{user}:{realm}:{password}".encode()).hexdigest()
    ha2 = hashlib.md5(f"{method}:{uri}".encode()).hexdigest()
    if qop:
        nc, cnonce = "00000001", "0a4f113b"
        resp = hashlib.md5(
            f"{ha1}:{nonce}:{nc}:{cnonce}:{qop}:{ha2}".encode()).hexdigest()
        return (f'Digest username="{user}", realm="{realm}", nonce="{nonce}", '
                f'uri="{uri}", qop={qop}, nc={nc}, cnonce="{cnonce}", '
                f'response="{resp}"')
    resp = hashlib.md5(f"{ha1}:{nonce}:{ha2}".encode()).hexdigest()
    return (f'Digest username="{user}", realm="{realm}", nonce="{nonce}", '
            f'uri="{uri}", response="{resp}"')


def _isapi(ip, user, password, http_fn=None):
    fn = http_fn or http_request
    for scheme, port in (("http", 80), ("https", 443), ("http", 8080)):
        if http_fn is None and not tcp_open(ip, port, 2):
            continue
        uri = "/ISAPI/System/deviceInfo"
        url = f"{scheme}://{ip}:{port}{uri}"
        status, headers, text = fn(url, insecure=True)
        if status == 401 and "digest" in headers.get("WWW-Authenticate", "").lower():
            auth = _digest_header(user, password, "GET", uri,
                                  headers["WWW-Authenticate"])
            status, _h, text = fn(url, headers={"Authorization": auth},
                                  insecure=True)
        if status == 200 and "deviceInfo" in text or "<model>" in text:
            def tag(t):
                m = re.search(rf"<{t}>([^<]+)</{t}>", text)
                return m.group(1) if m else ""
            return {"method": "ISAPI", "model": tag("model"),
                    "firmware": tag("firmwareVersion"),
                    "device_name": tag("deviceName")}
        if status == 401:
            return {"method": "ISAPI", "error": "login rejected (401)"}
    return None


def _onvif(ip, user, password, http_fn=None):
    fn = http_fn or http_request
    body = (b'<?xml version="1.0"?><s:Envelope '
            b'xmlns:s="http://www.w3.org/2003/05/soap-envelope" '
            b'xmlns:tds="http://www.onvif.org/ver10/device/wsdl">'
            b'<s:Body><tds:GetDeviceInformation/></s:Body></s:Envelope>')
    for port in (80, 8080, 8899):
        if http_fn is None and not tcp_open(ip, port, 2):
            continue
        status, _h, text = fn(
            f"http://{ip}:{port}/onvif/device_service", method="POST",
            data=body, headers={"Content-Type": "application/soap+xml"})
        if status == 200 and "GetDeviceInformationResponse" in text:
            def tag(t):
                m = re.search(rf"<[^>]*{t}[^>]*>([^<]+)<", text)
                return m.group(1) if m else ""
            return {"method": "ONVIF", "model": tag("Model"),
                    "firmware": tag("FirmwareVersion"),
                    "device_name": tag("Manufacturer")}
    return None


def _rtsp_banner(ip, timeout=3):
    if not tcp_open(ip, 554, 2):
        return ""
    try:
        with socket.create_connection((ip, 554), timeout=timeout) as s:
            s.sendall(f"OPTIONS rtsp://{ip}/ RTSP/1.0\r\nCSeq: 1\r\n\r\n".encode())
            return s.recv(1024).decode("utf-8", "replace").splitlines()[0]
    except OSError:
        return ""


def collect(inputs, devices=None, http_fn=None):
    user = (inputs.get("username") or "").strip()
    password = inputs.get("password") or ""
    targets = parse_targets(inputs.get("targets"), devices, ports=(554,))
    if not targets and devices:
        targets = parse_targets("", devices, categories=("CCTV",))
    findings, checked, needs, per = [], [], [], []
    if not targets:
        return result("cctv", GROUP["title"], "not_verified",
                      needs=["No CCTV targets: scan first (RTSP 554) or type camera/NVR IPs."])
    if (user, password) in DEFAULT_PAIRS and user:
        findings.append("CRITICAL: the CCTV credentials given are a known "
                        "default pair — change them on every camera/NVR now.")
    for ip in targets:
        info = None
        if user and password:
            info = _isapi(ip, user, password, http_fn) or \
                _onvif(ip, user, password, http_fn)
        banner = _rtsp_banner(ip) if http_fn is None else ""
        entry = {"ip": ip, "rtsp": banner, **(info or {})}
        per.append(entry)
        if info and not info.get("error"):
            checked.append(ip)
            findings.append(f"{ip} via {info['method']}: {info.get('device_name') or ''} "
                            f"{info.get('model') or 'model?'} · firmware "
                            f"{info.get('firmware') or 'unknown'} · RTSP {banner or 'n/a'}")
        else:
            findings.append(f"{ip}: RTSP {banner or 'not answering'} · "
                            f"{(info or {}).get('error') or 'device-info not readable'}")
    answers, sentinel = {}, {}
    if checked:
        sentinel["cctv.firmware"] = "partial"  # version seen; currency vs vendor = manual
        if (user, password) in DEFAULT_PAIRS:
            answers["default_pw"] = "no"
        else:
            answers["default_pw"] = "partial"
    # Isolation: CCTV IPs inside the office user subnet = not isolated
    subnet = (inputs.get("user_subnet") or "").strip()
    if subnet and "/" in subnet:
        import ipaddress
        try:
            net = ipaddress.ip_network(subnet, strict=False)
            inside = [ip for ip in targets
                      if ipaddress.ip_address(ip) in net]
            if inside:
                findings.append(f"CCTV on the office user subnet ({subnet}): "
                                + ", ".join(inside) +
                                " — move cameras/NVR to a dedicated CCTV VLAN.")
                sentinel["cctv.cctv-vlan"] = "fail"
            else:
                findings.append(f"CCTV IPs are outside the user subnet {subnet} — isolation looks present.")
                sentinel["cctv.cctv-vlan"] = "pass"
        except ValueError:
            needs.append(f"User subnet '{subnet}' is not valid CIDR.")
    else:
        needs.append("Give the office user subnet to auto-check CCTV VLAN isolation.")
    if not user or not password:
        needs.append("Give CCTV admin login for firmware/model auto-check, or skip this group.")
    sentinel.setdefault("cctv.cloud", "not_verified")
    status = "checked" if checked and len(checked) == len(targets) else \
        "partial" if per else "not_verified"
    return result("cctv", GROUP["title"], status, findings,
                  [f"cctv {ip}" for ip in checked], needs, answers,
                  sentinel, {"targets": targets, "per_device": per})
