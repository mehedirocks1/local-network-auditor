"""AI Security Analyst (module ai-analyst).

Edit this file to change this module's checks; no other module
file needs to change.
"""
from .base import Check, ModuleDef

MODULE = ModuleDef(
    id='ai-analyst',
    name='AI Security Analyst',
    weight=3,
    checks=(
        Check(key='analyst', label='Bangla/English Q&A', severity='low', fix='Rule-based analyst'),
        Check(key='evidence', label='Evidence-linked answers', severity='medium', fix='Cite findings'),
    ),
)


# --- Rule-based AI analyst (Bangla/English) ---------------------------------
# Answers only from audit findings; every claim cites a finding.  Kept in this
# module file so the analyst evolves with its module definition.
_TOPIC_MODULES = [
    (("cctv", "ক্যামেরা"), ("cctv",)),
    (("ransomware", "র‍্যানসম"), ("worm-ransomware", "backup-dr", "readiness")),
    (("whatsapp", "হোয়াটসঅ্যাপ"), ("app-activity",)),
    (("mikrotik", "router", "রাউটার"), ("mikrotik-auditor",)),
]


def ask(question, result):
    """Answer a Bangla/English question from an audit ``result`` dict."""
    ql = question.lower()
    findings = result["findings"]
    selected = None
    for keywords, module_ids in _TOPIC_MODULES:
        if any(w in ql for w in keywords):
            selected = [x for x in findings if x["module"] in module_ids]
            break
    if selected is None:
        selected = findings[:5]
    bangla = any("\u0980" <= ch <= "\u09ff" for ch in question)
    if bangla:
        lines = [f"সামগ্রিক স্কোর {result['overall_score']}/100 "
                 f"({result['rating']}), audit coverage {result['audit_coverage']}%।"]
        lines += [f"- {x['module_name']}: {x['check']} [{x['status']}] → {x['fix']}"
                  for x in selected[:5]] or ["- এই বিষয়ে কোনো finding নেই।"]
    else:
        lines = [f"Overall score {result['overall_score']}/100 "
                 f"({result['rating']}), audit coverage {result['audit_coverage']}%."]
        lines += [f"- {x['module_name']}: {x['check']} [{x['status']}] -> {x['fix']}"
                  for x in selected[:5]] or ["- No findings on this topic."]
    return "\n".join(lines)
