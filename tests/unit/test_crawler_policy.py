
import pytest

from sentinel.crawler.policy import classify_action, normalize_url, skip_reason, url_pattern
from sentinel.domain.sitemap import ActionKind


@pytest.mark.parametrize(
    "label,expected",
    [
        ("Filter", ActionKind.SAFE), ("Next", ActionKind.SAFE), ("Ver m\u00e1s", ActionKind.SAFE),
        ("Apply filters", ActionKind.SAFE), ("Search", ActionKind.SAFE), ("Details", ActionKind.SAFE),
        ("Delete product", ActionKind.WRITE), ("Save", ActionKind.WRITE), ("Pagar", ActionKind.WRITE),
        ("Add to cart", ActionKind.WRITE), ("Close case", ActionKind.WRITE), ("Place order", ActionKind.WRITE),
        ("Log out", ActionKind.FORBIDDEN), ("Cerrar sesi\u00f3n", ActionKind.FORBIDDEN), ("Delete my account", ActionKind.FORBIDDEN),
        ("Gizmo", ActionKind.UNKNOWN), ("", ActionKind.UNKNOWN),
    ],
)
def test_action_classification_is_conservative(label, expected):
    assert classify_action(label, "button")[0] == expected


def test_submit_buttons_in_forms_are_write_unless_clearly_read_only():
    assert classify_action("Go", "button", in_form=True)[0] == ActionKind.WRITE
    assert classify_action("Search", "button", in_form=True)[0] == ActionKind.SAFE
    assert classify_action("Anything", "input", input_type="submit")[0] == ActionKind.WRITE


def test_tabs_are_safe_by_role():
    assert classify_action("Reviews", "div", role="tab")[0] == ActionKind.SAFE


def test_url_normalisation():
    base = "https://shop.example.com/s/home"
    assert normalize_url("/s/products#top", base) == "https://shop.example.com/s/products"
    assert normalize_url("../x?a=1", base) == "https://shop.example.com/x?a=1"
    assert normalize_url("mailto:a@example.com", base) is None
    assert normalize_url("javascript:void(0)", base) is None
    assert normalize_url("ftp://x/y", base) is None


def test_skip_rules():
    assert skip_reason("https://x.com/secur/logout.jsp")
    assert skip_reason("https://x.com/files/report.pdf")
    assert skip_reason("https://x.com/s/products") is None


def test_record_ids_collapse_into_patterns():
    a = url_pattern("https://x.com/s/order/801LAB000000001YBE/detail")
    b = url_pattern("https://x.com/s/order/801LAB000000002YBE/detail")
    assert a == b and "{id}" in a
    assert url_pattern("https://x.com/s/product-categories") == "x.com/s/product-categories"
    assert url_pattern("https://x.com/s/order/801LAB000000001YBE?tab=1") != a
