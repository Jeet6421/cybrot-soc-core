"""PR 20 dashboard smoke tests. The pages must render, every API path they call must be a real route, and nothing the
hospital page uses may be retired or vendor-only. The browser behaviour (tabs by role, maker-checker, MFA prompt,
session end, escaping) was checked in a headless browser against mocked responses; see the PR description.
"""
import re
from pathlib import Path

import app as soc

STATIC = Path(soc.__file__).resolve().parent / "static"
PAGES = ("index.html", "vendor.html")
API_PATH = re.compile(r"[\"'`](/api/[^\"'`\s]*)")


LINKED = re.compile(r'(?:src|href)="/static/([^"]+)"')


def _page(name):
    """The page plus the static files it loads. Its behaviour now lives in those files (PR P), so the checks read both."""
    html = (STATIC / name).read_text(encoding="utf-8")
    return "\n".join([html, *((STATIC / f).read_text(encoding="utf-8") for f in LINKED.findall(html))])


def _called_paths():
    """Every /api path a page builds, with template holes filled by a sample id and the query string dropped."""
    found = set()
    for name in PAGES:
        for raw in API_PATH.findall(_page(name)):
            found.add(re.sub(r"\$\{[^}]*\}", "1", raw.split("?", 1)[0]))
    return found


def _is_route(path):
    for rule in soc.app.url_map.iter_rules():
        if rule.endpoint == "static":
            continue
        pattern = "^" + re.sub(r"<[^>]+>", "[^/]+", rule.rule) + "$"
        if re.match(pattern, path):
            return True
    return False


def test_both_pages_are_served(world):
    assert world.client.get("/").status_code == 200
    assert world.client.get("/vendor").status_code == 200


def test_every_api_path_the_pages_call_is_a_real_route():
    paths = _called_paths()
    assert paths, "the pages should call the API"
    missing = sorted(p for p in paths if not _is_route(p))
    assert not missing, f"pages call routes that do not exist: {missing}"


def test_the_new_read_endpoints_are_wired_into_the_dashboard():
    html = _page("index.html")
    assert "/api/audit-events" in html
    assert "/api/response-jobs" in html
    assert "/api/service-tier" in html
    assert "/api/executive-summary" in html


def test_retired_fields_and_vendor_only_buttons_are_not_in_the_hospital_page():
    html = _page("index.html")
    assert "to_owner" not in html
    for path in ("/api/demo", "/api/autolabel", "/api/reset"):
        assert path not in html


def test_the_hospital_page_hands_the_vendor_admin_to_the_control_plane():
    assert 'location.replace("/vendor")' in _page("index.html")


def test_hospital_page_handles_the_mfa_challenge_and_session_end():
    html = _page("index.html")
    assert "mfa_required" in html and "totp_code" in html
    assert "endSession(" in html and "sessionStorage" in html


def test_the_password_screen_comes_before_the_vendor_redirect():
    script = (STATIC / "index.js").read_text(encoding="utf-8")
    assert script.index("ME.must_change_password") < script.index('location.replace("/vendor")')
    vendor = (STATIC / "vendor.js").read_text(encoding="utf-8")
    assert "ME.must_change_password" in vendor and 'location.replace("/")' in vendor


def test_each_ciso_lens_opens_and_jumps_to_a_real_view():
    import re
    src = (STATIC / "ciso.js").read_text(encoding="utf-8")
    views = set(re.findall(r'data-ciso-view="([a-z]+)"', src))
    assert views == {"overview", "clinical", "compliance", "roi"}
    lens_views = set(re.findall(r'view:"([a-z]+)"', src))
    assert lens_views <= views
    block = src[src.index("const focus={"):src.index("}[CISO_STATE.lens]")]
    focus_views = set(re.findall(r'"([a-z]+)"\]', block))
    assert focus_views and focus_views <= views
    assert "data-ciso-jump" in src

