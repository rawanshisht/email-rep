import pytest
import pytest_asyncio
from unittest.mock import AsyncMock, MagicMock, patch

from src.blocklist import BlocklistManager
from src.classifier import ClassificationResult, classify_domain


def make_blocklist(*domains: str) -> BlocklistManager:
    bl = BlocklistManager.__new__(BlocklistManager)
    bl._domains = frozenset(domains)
    bl._reload_interval = 300
    bl._urls = []
    return bl


@pytest.mark.asyncio
async def test_blocklist_hit():
    bl = make_blocklist("mailinator.com", "guerrillamail.com")
    result = await classify_domain("mailinator.com", bl)
    assert result.disposable is True
    assert result.score == 1.0
    assert result.reason == "blocklist"


@pytest.mark.asyncio
async def test_clean_domain():
    bl = make_blocklist("mailinator.com")
    with patch("src.classifier._mx_is_disposable", new=AsyncMock(return_value=False)):
        result = await classify_domain("gmail.com", bl)
    assert result.disposable is False
    assert result.score == 0.0
    assert result.degraded is False


@pytest.mark.asyncio
async def test_mx_fingerprint_hit():
    bl = make_blocklist()
    with patch("src.classifier._mx_is_disposable", new=AsyncMock(return_value=True)):
        result = await classify_domain("unknown-disposable.com", bl)
    assert result.disposable is True
    assert result.score == 0.95
    assert result.reason == "mx_fingerprint"


@pytest.mark.asyncio
async def test_degraded_on_dns_failure():
    bl = make_blocklist()
    with patch("src.classifier._mx_is_disposable", new=AsyncMock(return_value=None)):
        result = await classify_domain("unknowndomain.example", bl)
    assert result.disposable is False
    assert result.degraded is True


@pytest.mark.asyncio
async def test_blocklist_case_insensitive():
    bl = make_blocklist("mailinator.com")
    result = await classify_domain("MAILINATOR.COM", bl)
    assert result.disposable is True


def test_blocklist_contains():
    bl = make_blocklist("guerrillamail.com")
    assert bl.contains("guerrillamail.com") is True
    assert bl.contains("GUERRILLAMAIL.COM") is True
    assert bl.contains("gmail.com") is False
