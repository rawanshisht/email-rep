import logging
from dataclasses import dataclass, field
from typing import Optional

import dns.asyncresolver
import dns.exception

from .blocklist import BlocklistManager

logger = logging.getLogger(__name__)

# MX hosts associated with known disposable providers
_DISPOSABLE_MX: frozenset[str] = frozenset([
    "guerrillamail.info",
    "sharklasers.com",
    "grr.la",
    "guerrillamail.biz",
    "guerrillamail.de",
    "guerrillamail.net",
    "guerrillamail.org",
    "spam4.me",
    "yopmail.com",
    "mailnull.com",
    "spamgourmet.com",
    "trashmail.com",
    "trashmail.me",
    "trashmail.net",
    "dispostable.com",
    "mailnesia.com",
    "tempinbox.com",
    "throwam.com",
    "throwam.net",
    "mailinator.com",
    "maildrop.cc",
    "tempr.email",
    "discard.email",
    "fakeinbox.com",
    "getairmail.com",
])


@dataclass
class ClassificationResult:
    disposable: bool
    score: float        # 0.0 = clean, 1.0 = definitely disposable
    reason: str
    degraded: bool = False


async def _mx_is_disposable(domain: str) -> Optional[bool]:
    """Return True if MX fingerprint matches a known disposable provider, None on DNS error."""
    try:
        answers = await dns.asyncresolver.resolve(domain, "MX")
        for rdata in answers:
            mx_host = str(rdata.exchange).rstrip(".").lower()
            for known in _DISPOSABLE_MX:
                if mx_host == known or mx_host.endswith("." + known):
                    return True
        return False
    except (dns.exception.DNSException, Exception) as exc:
        logger.debug("MX lookup failed for %s: %s", domain, exc)
        return None


async def classify_domain(domain: str, blocklist: BlocklistManager) -> ClassificationResult:
    domain = domain.lower().strip()

    # 1. Blocklist — O(1), no I/O
    if blocklist.contains(domain):
        return ClassificationResult(disposable=True, score=1.0, reason="blocklist")

    # 2. MX fingerprint
    mx_result = await _mx_is_disposable(domain)
    if mx_result is True:
        return ClassificationResult(disposable=True, score=0.95, reason="mx_fingerprint")

    return ClassificationResult(
        disposable=False,
        score=0.0,
        reason="clean",
        degraded=(mx_result is None),  # DNS error → partial signal only
    )
