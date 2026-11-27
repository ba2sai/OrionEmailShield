"""Deterministic lookalike and multilingual (ES/EN/PT) social-engineering detectors."""

from __future__ import annotations

import unicodedata

_DIRECT_ACCOUNT_CHANGE_PHRASES = (
    # Spanish
    "nueva cuenta bancaria",
    "cambio de cuenta",
    "cambio de datos bancarios",
    "actualizar cuenta bancaria",
    "modificacion de cuenta bancaria",
    # English
    "new bank account",
    "updated bank details",
    "change of bank account",
    "updated wire instructions",
    "changed our bank account",
    # Portuguese
    "nova conta bancaria",
    "alteracao de conta bancaria",
    "novos dados bancarios",
    "atualizacao de dados bancarios",
)

_FINANCIAL_OR_CREDENTIAL_CUES = (
    # Spanish
    "transferencia",
    "desembolso",
    "cuenta bancaria",
    "datos bancarios",
    "credenciales",
    "contrasena",
    # English
    "wire transfer",
    "bank account",
    "routing number",
    "iban",
    "swift",
    "invoice payment",
    "reset password",
    "verify your account",
    # Portuguese
    "transferencia bancaria",
    "conta bancaria",
    "pagamento",
    "reembolso",
    "redefinir senha",
    "credenciais",
)

_URGENCY_OR_SECRECY_CUES = (
    # Spanish
    "urgente",
    "inmediato",
    "antes del cierre",
    "estricta confidencialidad",
    "confidencial",
    "no compartir",
    # English
    "urgent",
    "immediately",
    "before close of business",
    "strictly confidential",
    "do not share",
    "asap",
    # Portuguese
    "urgente",
    "imediato",
    "antes do fechamento",
    "estrita confidencialidade",
    "sigilo",
    "confidencial",
)


def _normalize_ascii_folded(text: str) -> str:
    decomposed = unicodedata.normalize("NFKD", text)
    stripped = "".join(ch for ch in decomposed if not unicodedata.combining(ch))
    return " ".join(stripped.lower().split())


def levenshtein_distance(a: str, b: str) -> int:
    """Compute Levenshtein edit distance in pure Python."""
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)

    prev = list(range(len(b) + 1))
    for i, ch_a in enumerate(a, start=1):
        curr = [i]
        for j, ch_b in enumerate(b, start=1):
            cost = 0 if ch_a == ch_b else 1
            curr.append(min(prev[j] + 1, curr[j - 1] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def _confusable_skeleton(label: str) -> str:
    return (
        label.lower()
        .replace("0", "o")
        .replace("1", "l")
        .replace("3", "e")
        .replace("5", "s")
        .replace("rn", "m")
        .replace("vv", "w")
    )


def detect_lookalike(
    candidate_domain: str,
    protected_domains: tuple[str, ...],
    *,
    has_mixed_scripts: bool,
) -> tuple[bool, str | None, str]:
    """Detect mixed-script homographs or close typosquatting against protected domains."""
    clean_candidate = candidate_domain.strip().lower().rstrip(".")
    if not clean_candidate:
        return False, None, "empty_domain"

    if has_mixed_scripts:
        return True, None, "mixed_script_homograph"

    cand_label = clean_candidate.split(".", 1)[0]
    cand_skel = _confusable_skeleton(cand_label)

    for protected in protected_domains:
        clean_prot = protected.strip().lower().rstrip(".")
        if not clean_prot or clean_candidate == clean_prot:
            continue

        prot_label = clean_prot.split(".", 1)[0]
        prot_skel = _confusable_skeleton(prot_label)

        if cand_label != prot_label and cand_skel == prot_skel:
            return True, clean_prot, "confusable_character_substitution"

        dist = levenshtein_distance(cand_label, prot_label)
        if 1 <= dist <= 2 and len(prot_label) >= 5:
            return True, clean_prot, f"edit_distance_{dist}"

    return False, None, "no_lookalike_match"


def detect_financial_social_engineering(
    subject: str | None,
    body_text: str,
) -> tuple[bool, tuple[str, ...]]:
    """Detect ES/EN/PT bank-change or urgent financial/credential social-engineering patterns."""
    combined = _normalize_ascii_folded(f"{subject or ''} {body_text}")
    if not combined:
        return False, ()

    matched_cues: list[str] = []
    for phrase in _DIRECT_ACCOUNT_CHANGE_PHRASES:
        if phrase in combined:
            matched_cues.append(f"account_change:{phrase}")

    if matched_cues:
        return True, tuple(matched_cues)

    fin_hits = [cue for cue in _FINANCIAL_OR_CREDENTIAL_CUES if cue in combined]
    urg_hits = [cue for cue in _URGENCY_OR_SECRECY_CUES if cue in combined]
    if fin_hits and urg_hits:
        return True, (f"financial:{fin_hits[0]}", f"urgency_or_secrecy:{urg_hits[0]}")

    return False, ()
