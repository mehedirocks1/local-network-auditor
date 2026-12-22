"""Shared helpers for auto-check collectors (v8).

Every collector takes the inputs the wizard asked for, runs READ-ONLY
checks, and returns evidence + mapped answers. Credentials are used in
memory only: they are never stored, logged, or copied into results
(see strip_secrets, applied again before any report is built).
"""
import ipaddress, json, re, socket, ssl, urllib.request, urllib.error

SECRET_KEYS = ("password", "passwd", "secret", "token", "api_key",
               "apikey", "credential", "private_key")


def strip_secrets(obj):
    """Recursively remove secret-looking values before reporting."""
    if isinstance(obj, dict):
        return {k: ("[redacted]" if any(s in k.lower() for s in SECRET_KEYS)
                    else strip_secrets(v)) for k, v in obj.items()}
    if isinstance(obj, list):
        return [strip_secrets(v) for v in obj]
    return obj


def normalize_target_ip(value):
    """Same paste-tolerant normalization as the main auditor."""
    t = str(value or "").strip()
    t = t.translate({0x09E6+i: str(i) for i in range(10)})
    t = t.translate({0xFF10+i: str(i) for i in range(10)})
    t = t.replace("．", ".").replace("：", ":").replace("／", "/")
    t = re.sub(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", "", t)
    t = t.split("/")[0].split("?")[0].split("#")[0].strip()
    if "@" in t: t = t.rsplit("@", 1)[1]
    if t.startswith("[") and "]" in t:
        t = t[1:t.index("]")]
    elif t.count(":") == 1:
        t = t.split(":")[0]
    return t.strip().rstrip(".")

def is_private(ip):
    try:
        a = ipaddress.ip_address(normalize_target_ip(ip))
        return a.is_private or a.is_loopback
    except ValueError:
        return False


def parse_targets(text, devices=None, ports=(), categories=(), limit=50):
    """Manual comma/space list wins; else auto-pick from scan devices."""
    out = []
    for tok in re.split(r"[,\s;]+", str(text or "")):
        tok = normalize_target_ip(tok)
        if tok and is_private(tok) and tok not in out:
            out.append(tok)
    if not out and devices:
        for d in devices:
            ip = d.get("ip", "")
            if not is_private(ip) or ip in out:
                continue
            if ports and not (set(d.get("open_ports", [])) & set(ports)):
                continue
            if categories and d.get("category", "") not in categories:
                continue
            out.append(ip)
    return out[:limit]


def tcp_open(ip, port, timeout=2):
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except OSError:
        return False


def http_request(url, method="GET", headers=None, data=None, timeout=8,
                 opener=None, insecure=False):
    """Return (status, headers_dict, body_text). Never raises for HTTP."""
    req = urllib.request.Request(url, method=method, data=data,
                                 headers=headers or {})
    ctx = ssl._create_unverified_context() if insecure else None
    try:
        if opener is not None:
            resp = opener(req, timeout=timeout)
        elif ctx is not None:
            resp = urllib.request.urlopen(req, timeout=timeout, context=ctx)
        else:
            resp = urllib.request.urlopen(req, timeout=timeout)
        with resp:
            return resp.status, dict(resp.headers), \
                resp.read(200000).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers or {}), \
            e.read(200000).decode("utf-8", "replace")
    except Exception as e:  # DNS/connect/TLS — evidence, not a crash
        return 0, {}, f"{type(e).__name__}: {e}"


def result(group_id, title, status, findings=None, checked=None,
           needs=None, answers=None, sentinel=None, detail=None):
    return {"id": group_id, "title": title, "status": status,
            "findings": findings or [], "checked": checked or [],
            "needs_enabling": needs or [], "answers": answers or {},
            "sentinel_answers": sentinel or {}, "detail": detail or {}}


def ratio_answer(good, total):
    """yes/pass only when every checked target is good."""
    if not total:
        return None
    if good == total:
        return "yes"
    return "partial" if good else "no"


def sentinel_of(answer):
    return {"yes": "pass", "partial": "partial", "no": "fail"}.get(answer)


def ssh_run(ip, username, password, commands, timeout=10, client=None):
    """Read-only allowlisted SSH commands via paramiko if installed.

    Returns dict command->output, or {'_error': reason}. Commands are
    fixed strings chosen by collectors, never user input."""
    if client is None:
        try:
            import paramiko
        except ImportError:
            return {"_error": "paramiko not installed (pip install paramiko, "
                              "or use the Install button in STEP 1)"}
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            client.connect(ip, username=username, password=password,
                           timeout=timeout, banner_timeout=timeout,
                           auth_timeout=timeout, look_for_keys=False,
                           allow_agent=False)
        except Exception as e:
            return {"_error": f"SSH login failed: {type(e).__name__}"}
    out = {}
    try:
        for cmd in commands:
            try:
                _in, stdout, _err = client.exec_command(cmd, timeout=timeout)
                out[cmd] = stdout.read(20000).decode("utf-8", "replace")
            except Exception as e:
                out[cmd] = f"({type(e).__name__})"
    finally:
        try:
            client.close()
        except Exception:
            pass
    return out
