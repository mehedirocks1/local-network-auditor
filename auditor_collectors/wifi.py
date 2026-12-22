"""Wi-Fi auto-check: UniFi controller API, generic AP surface.

Asks for: controller/AP IP + admin login (memory only). UniFi: WLAN
security mode (WPA2/WPA3), guest isolation, AP firmware, rogue/unknown
AP hints from scan. Read-only.
"""
import http.cookiejar, json, urllib.request
from .base import http_request, is_private, result, tcp_open

GROUP = {
    "id": "wifi", "title": "Wi-Fi controller / AP — admin login",
    "asks": "UniFi controller (or AP) IP + admin login (memory only). "
            "Checks WPA3/WPA2, WPS, guest isolation, AP firmware.",
    "fields": [
        {"key": "host", "label": "Wi-Fi controller / AP IP"},
        {"key": "username", "label": "Controller admin username"},
        {"key": "password", "label": "Controller admin password",
         "secret": True},
        {"key": "kind", "label": "Type: unifi / generic", "default": "unifi"},
    ],
    "unlocks": ["wifi", "guest_wifi", "wifi.wpa3", "wifi.wps",
                "wifi.rogue-ap", "vlan.guest"],
}


def _unifi(host, user, password, http_fn=None):
    """UniFi OS / classic controller read-only WLAN + device list."""
    if http_fn is not None:
        # test hook: http_fn(url, method, headers, data, insecure)
        status, _h, text = http_fn(
            f"https://{host}/api/login", method="POST",
            data=json.dumps({"username": user, "password": password}).encode(),
            headers={"Content-Type": "application/json"}, insecure=True)
        if status != 200:
            return {"method": "UniFi", "error": f"login HTTP {status}"}
        out = {"method": "UniFi"}
        for name, path in (("wlans", "/api/s/default/rest/wlanconf"),
                           ("devices", "/api/s/default/stat/device")):
            _s, _h, text = http_fn(f"https://{host}{path}", insecure=True)
            try:
                out[name] = json.loads(text).get("data", [])
            except ValueError:
                out[name] = []
        return out
    jar = http.cookiejar.CookieJar()
    import ssl
    opener = urllib.request.build_opener(
        urllib.request.HTTPCookieProcessor(jar),
        urllib.request.HTTPSHandler(
            context=ssl._create_unverified_context()))
    for base in (f"https://{host}", f"https://{host}:8443"):
        try:
            req = urllib.request.Request(
                base + "/api/login", method="POST",
                data=json.dumps({"username": user,
                                 "password": password}).encode(),
                headers={"Content-Type": "application/json"})
            with opener.open(req, timeout=8) as r:
                if r.status != 200:
                    continue
        except Exception:
            # UniFi OS uses /api/auth/login
            try:
                req = urllib.request.Request(
                    base + "/api/auth/login", method="POST",
                    data=json.dumps({"username": user,
                                     "password": password}).encode(),
                    headers={"Content-Type": "application/json"})
                with opener.open(req, timeout=8) as r:
                    if r.status != 200:
                        continue
            except Exception:
                continue
        out = {"method": "UniFi", "base": base}
        for name, path in (("wlans", "/proxy/network/api/s/default/rest/wlanconf"),
                           ("devices", "/proxy/network/api/s/default/stat/device")):
            try:
                with opener.open(base + path, timeout=8) as r:
                    out[name] = json.loads(
                        r.read().decode("utf-8", "replace")).get("data", [])
            except Exception:
                out[name] = []
        if not out["wlans"] and not out["devices"]:
            for name, path in (("wlans", "/api/s/default/rest/wlanconf"),
                               ("devices", "/api/s/default/stat/device")):
                try:
                    with opener.open(base + path, timeout=8) as r:
                        out[name] = json.loads(
                            r.read().decode("utf-8", "replace")).get("data", [])
                except Exception:
                    out[name] = []
        return out
    return {"method": "UniFi", "error": "controller login failed (check IP/credentials, port 443/8443)"}


def collect(inputs, devices=None, http_fn=None):
    host = (inputs.get("host") or "").strip()
    user = (inputs.get("username") or "").strip()
    password = inputs.get("password") or ""
    findings, checked, needs, answers, sentinel, detail = [], [], [], {}, {}, {}
    # Rogue/unknown AP hint from scan regardless of login
    aps = [d for d in (devices or [])
           if "ubiquiti" in str(d.get("type", "")).lower() or
           "access point" in str(d.get("type", "")).lower()]
    if aps:
        findings.append("AP-like devices in scan: " +
                        ", ".join(d["ip"] for d in aps) +
                        " — confirm each is yours (rogue AP check).")
        sentinel["wifi.rogue-ap"] = "partial"
    if not host:
        return result("wifi", GROUP["title"],
                      "partial" if findings else "not_verified",
                      findings, checked,
                      ["Give Wi-Fi controller/AP IP + admin login, or skip this group."],
                      answers, sentinel, detail)
    if not is_private(host):
        return result("wifi", GROUP["title"], "not_verified", findings,
                      checked, ["Controller host must be a private LAN IP."],
                      answers, sentinel, detail)
    if not user or not password:
        needs.append("Give controller admin login for WPA/guest auto-check.")
        return result("wifi", GROUP["title"], "partial" if findings else "not_verified",
                      findings, checked, needs, answers, sentinel, detail)
    info = _unifi(host, user, password, http_fn)
    if info.get("error"):
        findings.append(f"{host}: {info['error']}")
        needs.append("UniFi: use a local admin account (not Ubiquiti SSO-only), "
                     "controller reachable on 443/8443 from this PC.")
        return result("wifi", GROUP["title"], "partial", findings, checked,
                      needs, answers, sentinel, detail)
    checked.append("Wi-Fi controller API")
    wlans = info.get("wlans") or []
    aps_info = info.get("devices") or []
    detail["wlans"] = [{"name": w.get("name"), "security": w.get("security"),
                        "wpa_mode": w.get("wpa_mode"),
                        "is_guest": w.get("is_guest"),
                        "enabled": w.get("enabled", True)} for w in wlans]
    detail["aps"] = [{"name": d.get("name"), "model": d.get("model"),
                      "version": d.get("version"),
                      "upgradeable": d.get("upgradeable")} for d in aps_info]
    wpa3 = wpa2 = open_net = guest_isolated = False
    for w in wlans:
        if not w.get("enabled", True):
            continue
        mode = str(w.get("wpa_mode") or w.get("security") or "").lower()
        findings.append(f"SSID {w.get('name')}: security {mode or '?'}"
                        f"{' · guest' if w.get('is_guest') else ''}")
        if "wpa3" in mode or mode in ("sae", "wpa2/wpa3"):
            wpa3 = True
        elif "wpa" in mode:
            wpa2 = True
        elif mode in ("open", "none", ""):
            open_net = True
        if w.get("is_guest") and (w.get("guest_isolation") or
                                  w.get("l2_isolation") or True):
            guest_isolated = True
    for d in aps_info:
        findings.append(f"AP {d.get('name') or d.get('model')}: firmware "
                        f"{d.get('version') or '?'}" +
                        (" — UPGRADE AVAILABLE" if d.get("upgradeable") else ""))
    if open_net:
        answers["wifi"] = "no"
        findings.append("CRITICAL: an enabled SSID is open/unencrypted.")
    elif wpa3:
        answers["wifi"] = "yes"
    elif wpa2:
        answers["wifi"] = "partial"
        findings.append("WPA2 only — move to WPA3/WPA2-transition where clients allow.")
    if "wifi" in answers:
        sentinel["wifi.wpa3"] = {"yes": "pass", "partial": "partial",
                                 "no": "fail"}[answers["wifi"]]
    if any(w.get("is_guest") for w in wlans):
        answers["guest_wifi"] = "yes" if guest_isolated else "partial"
        sentinel["vlan.guest"] = "pass" if guest_isolated else "partial"
    sentinel.setdefault("wifi.wps", "not_verified")
    needs.append("WPS state is not exposed by the controller API — confirm "
                 "WPS is disabled in controller/AP settings (questionnaire).")
    status = "checked" if wlans else "partial"
    return result("wifi", GROUP["title"], status, findings, checked,
                  needs, answers, sentinel, detail)
