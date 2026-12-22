"""Identity auto-check: Active Directory (LDAP), Microsoft 365 (Graph),
and email authentication (SPF/DKIM/DMARC via DNS-over-HTTPS).

Asks for whichever exists: AD server + bind account, and/or M365 app
registration (tenant/client/secret, read-only Graph permissions), and
the company domain for SPF/DKIM/DMARC. All read-only, memory only.
"""
import json, re, socket, time, urllib.parse
from .base import http_request, is_private, result

GROUP = {
    "id": "identity", "title": "Identity — AD / Microsoft 365 / email domain",
    "asks": "Give what you have: AD server IP + read-only bind account, "
            "and/or M365 app registration (tenant ID, client ID, secret; "
            "Graph read-only: User.Read.All, Policy.Read.All, "
            "AuditLog.Read.All), plus company domain for SPF/DKIM/DMARC.",
    "fields": [
        {"key": "ad_server", "label": "AD / domain controller IP (optional)"},
        {"key": "ad_user", "label": "AD bind user (user@domain)"},
        {"key": "ad_password", "label": "AD bind password", "secret": True},
        {"key": "m365_tenant", "label": "M365 tenant ID (optional)"},
        {"key": "m365_client", "label": "M365 app client ID"},
        {"key": "m365_secret", "label": "M365 app client secret", "secret": True},
        {"key": "domain", "label": "Company email domain (SPF/DKIM/DMARC)"},
        {"key": "dkim_selector", "label": "DKIM selector (default: selector1)"},
    ],
    "unlocks": ["mfa", "least_priv", "email_auth", "identity.mfa",
                "identity.inactive", "identity.privileged",
                "protocol-compliance.spf-dkim-dmarc"],
}

# ---- email auth via Cloudflare DoH (public DNS data only) -------------

def _doh(name, http_fn=None):
    fn = http_fn or http_request
    url = "https://cloudflare-dns.com/dns-query?" + urllib.parse.urlencode(
        {"name": name, "type": "TXT"})
    status, _h, text = fn(url, headers={"Accept": "application/dns-json"})
    if status != 200:
        return []
    try:
        data = json.loads(text)
    except ValueError:
        return []
    return [a.get("data", "").strip('"').replace('" "', "")
            for a in data.get("Answer", []) if a.get("type") == 16]


def email_auth(domain, selector="selector1", http_fn=None):
    domain = re.sub(r"[^a-z0-9.\-]", "", (domain or "").lower())
    if not domain or "." not in domain:
        return None
    spf = [t for t in _doh(domain, http_fn) if t.lower().startswith("v=spf1")]
    dmarc = [t for t in _doh("_dmarc." + domain, http_fn)
             if t.lower().startswith("v=dmarc1")]
    dkim = [t for t in _doh(f"{selector}._domainkey.{domain}", http_fn)
            if "v=dkim1" in t.lower() or "p=" in t.lower()]
    policy = ""
    if dmarc:
        m = re.search(r"p=(\w+)", dmarc[0])
        policy = m.group(1) if m else ""
    return {"domain": domain, "spf": bool(spf), "dkim": bool(dkim),
            "dmarc": bool(dmarc), "dmarc_policy": policy,
            "spf_record": spf[0][:160] if spf else "",
            "dmarc_record": dmarc[0][:160] if dmarc else ""}


# ---- Active Directory --------------------------------------------------

def _ad_via_ldap3(server, user, password, base_dn=None, ldap_module=None):
    ldap3 = ldap_module
    if ldap3 is None:
        try:
            import ldap3 as _l
            ldap3 = _l
        except ImportError:
            return None
    srv = ldap3.Server(server, get_info=ldap3.ALL, connect_timeout=8)
    conn = ldap3.Connection(srv, user=user, password=password,
                            auto_bind=True, receive_timeout=15)
    base = base_dn or srv.info.other.get("defaultNamingContext", [""])[0]
    conn.search(base, "(objectClass=user)",
                attributes=["sAMAccountName", "userAccountControl",
                            "lastLogonTimestamp", "memberOf"])
    now = time.time()
    users = []
    for e in conn.entries:
        uac = int(e.userAccountControl.value or 0) \
            if e.userAccountControl else 0
        last = e.lastLogonTimestamp.value if e.lastLogonTimestamp else None
        last_ts = last.timestamp() if hasattr(last, "timestamp") else None
        groups = [str(g) for g in (e.memberOf.values if e.memberOf else [])]
        users.append({
            "name": str(e.sAMAccountName) if e.sAMAccountName else "?",
            "disabled": bool(uac & 2),
            "inactive_days": round((now - last_ts) / 86400)
                if last_ts else None,
            "privileged": any(re.search(
                r"Domain Admins|Enterprise Admins|Schema Admins", g)
                for g in groups)})
    conn.unbind()
    return users


def ad_summary(users):
    enabled = [u for u in users if not u["disabled"]]
    inactive = [u for u in enabled
                if u["inactive_days"] is not None and u["inactive_days"] > 90]
    privileged = [u for u in enabled if u["privileged"]]
    return {"total_users": len(users), "enabled": len(enabled),
            "inactive_90d": [u["name"] for u in inactive],
            "privileged_enabled": [u["name"] for u in privileged]}


# ---- Microsoft 365 / Graph ---------------------------------------------

def _graph_token(tenant, client, secret, http_fn=None):
    fn = http_fn or http_request
    url = f"https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token"
    data = urllib.parse.urlencode({
        "client_id": client, "client_secret": secret,
        "scope": "https://graph.microsoft.com/.default",
        "grant_type": "client_credentials"}).encode()
    status, _h, text = fn(url, method="POST", data=data, headers={
        "Content-Type": "application/x-www-form-urlencoded"})
    if status != 200:
        raise RuntimeError(f"Graph token HTTP {status} — check tenant/client/secret + admin consent")
    return json.loads(text)["access_token"]


def _graph_get(token, path, http_fn=None):
    fn = http_fn or http_request
    status, _h, text = fn("https://graph.microsoft.com/v1.0" + path,
                          headers={"Authorization": "Bearer " + token})
    if status != 200:
        return {"_error": f"HTTP {status}", "_path": path}
    return json.loads(text)


def m365_summary(tenant, client, secret, http_fn=None):
    token = _graph_token(tenant, client, secret, http_fn)
    users = _graph_get(token, "/users?$select=accountEnabled,userPrincipalName&$top=999", http_fn)
    policies = _graph_get(token, "/identity/conditionalAccess/policies", http_fn)
    mfa = _graph_get(token, "/reports/authenticationMethods/userRegistrationDetails", http_fn)
    user_list = users.get("value", []) if isinstance(users, dict) else []
    enabled = [u for u in user_list if u.get("accountEnabled")]
    ca = policies.get("value", []) if isinstance(policies, dict) else []
    ca_mfa = [p for p in ca if p.get("state") == "enabled" and
              "mfa" in json.dumps(p.get("grantControls") or {}).lower()]
    reg = mfa.get("value", []) if isinstance(mfa, dict) else []
    mfa_ok = [r for r in reg if r.get("isMfaRegistered")]
    return {"users": len(user_list), "enabled_users": len(enabled),
            "conditional_access_policies": len(ca),
            "ca_mfa_policies": len(ca_mfa),
            "mfa_registered": len(mfa_ok), "mfa_report_rows": len(reg),
            "errors": [x for x in (users, policies, mfa)
                       if isinstance(x, dict) and x.get("_error")]}


def collect(inputs, devices=None, http_fn=None, ldap_module=None):
    findings, checked, needs, answers, sentinel, detail = [], [], [], {}, {}, {}
    did = False
    # Email auth
    if (inputs.get("domain") or "").strip():
        ea = email_auth(inputs["domain"],
                        (inputs.get("dkim_selector") or "selector1").strip(),
                        http_fn)
        if ea:
            did = True
            detail["email_auth"] = ea
            findings.append(
                f"Email auth {ea['domain']}: SPF {'OK' if ea['spf'] else 'MISSING'} · "
                f"DKIM {'OK' if ea['dkim'] else 'MISSING'} · "
                f"DMARC {'p=' + ea['dmarc_policy'] if ea['dmarc'] else 'MISSING'}")
            ok = ea["spf"] and ea["dkim"] and ea["dmarc_policy"] in ("quarantine", "reject")
            answers["email_auth"] = "yes" if ok else \
                "partial" if (ea["spf"] or ea["dmarc"]) else "no"
            sentinel["protocol-compliance.spf-dkim-dmarc"] = \
                {"yes": "pass", "partial": "partial", "no": "fail"}[answers["email_auth"]]
            checked.append("SPF/DKIM/DMARC DNS")
    # AD
    server = (inputs.get("ad_server") or "").strip()
    if server:
        if not is_private(server):
            needs.append("AD server must be a private LAN IP.")
        elif not inputs.get("ad_user") or not inputs.get("ad_password"):
            needs.append("AD bind user/password missing.")
        else:
            try:
                users = _ad_via_ldap3(server, inputs["ad_user"],
                                      inputs["ad_password"],
                                      ldap_module=ldap_module)
            except Exception as e:
                users = None
                findings.append(f"AD LDAP failed: {type(e).__name__} — check server/bind account/LDAPS.")
            if users is None and not findings:
                # ldap3 missing: at least verify the port answers
                reachable = False
                for port in (636, 389):
                    try:
                        with socket.create_connection((server, port), timeout=3):
                            reachable = True
                            break
                    except OSError:
                        pass
                findings.append(f"AD server {server}: LDAP port {'reachable' if reachable else 'NOT reachable'}; "
                                "full user audit needs ldap3.")
                needs.append("Install ldap3 for full AD audit: pip install ldap3 "
                             "(inactive/privileged account check).")
                did = did or reachable
            elif users is not None:
                did = True
                s = ad_summary(users)
                detail["ad"] = s
                findings.append(f"AD: {s['total_users']} users, {s['enabled']} enabled, "
                                f"{len(s['inactive_90d'])} inactive >90d still enabled, "
                                f"{len(s['privileged_enabled'])} enabled privileged accounts.")
                if s["inactive_90d"]:
                    findings.append("Disable/review inactive: " + ", ".join(s["inactive_90d"][:15]))
                sentinel["identity.inactive"] = "pass" if not s["inactive_90d"] else "fail"
                sentinel["identity.privileged"] = "partial" if s["privileged_enabled"] else "pass"
                answers["least_priv"] = "partial" if s["privileged_enabled"] else "yes"
                checked.append("AD users (LDAP)")
    # M365
    if (inputs.get("m365_tenant") or "").strip():
        if not inputs.get("m365_client") or not inputs.get("m365_secret"):
            needs.append("M365 client ID + secret missing.")
        else:
            try:
                s = m365_summary(inputs["m365_tenant"].strip(),
                                 inputs["m365_client"].strip(),
                                 inputs["m365_secret"], http_fn)
                did = True
                detail["m365"] = s
                findings.append(f"M365: {s['enabled_users']}/{s['users']} users enabled · "
                                f"Conditional Access policies {s['conditional_access_policies']} "
                                f"({s['ca_mfa_policies']} enforcing MFA) · "
                                f"MFA registered {s['mfa_registered']}/{s['mfa_report_rows']}.")
                if s["ca_mfa_policies"] or (s["mfa_report_rows"] and
                        s["mfa_registered"] == s["mfa_report_rows"]):
                    answers["mfa"] = "yes"
                elif s["mfa_registered"]:
                    answers["mfa"] = "partial"
                else:
                    answers["mfa"] = "no"
                sentinel["identity.mfa"] = {"yes": "pass", "partial": "partial",
                                            "no": "fail"}[answers["mfa"]]
                checked.append("Microsoft 365 Graph")
                for e in s["errors"]:
                    needs.append(f"Graph {e['_path']}: {e['_error']} — grant read-only permission + admin consent.")
            except Exception as e:
                findings.append(f"M365 check failed: {e}")
                needs.append("Create M365 app registration with read-only Graph "
                             "permissions (User.Read.All, Policy.Read.All, "
                             "AuditLog.Read.All) + admin consent, then re-run.")
    if not did and not findings:
        return result("identity", GROUP["title"], "not_verified",
                      needs=["Give AD login, M365 app registration, or at "
                             "least the email domain — or skip this group."])
    status = "checked" if checked and not needs else "partial" if did else "not_verified"
    return result("identity", GROUP["title"], status, findings, checked,
                  needs, answers, sentinel, detail)
