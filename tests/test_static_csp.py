"""PR P: the pages carry no inline script, style or event-handler code, so the Content-Security-Policy needs no
'unsafe-inline'. The pages and their JS are checked as files on disk, the CSP as the nginx config that serves them,
and the static files are fetched through the app, so a regression fails here before it reaches a browser."""
import re
from pathlib import Path

import app as soc

ROOT = Path(soc.__file__).resolve().parent
STATIC = ROOT / "static"
PAGES = ("index.html", "vendor.html")
TAG = re.compile(r"<[a-zA-Z][^>]*>")
SCRIPT_OPEN = re.compile(r"<script\b", re.I)
SRC = re.compile(r'\bsrc="([^"]+)"')
HREF = re.compile(r'\bhref="([^"]+)"')
EVENT_ATTR = re.compile(r"\son[a-z]+\s*=", re.I)
STYLE_ATTR = re.compile(r"\sstyle\s*=", re.I)
# Inline handler or style attributes written into JS template strings are blocked by the CSP too. The lookbehind means
# a markup attribute (after a space, quote or backslash), so identifiers such as `one = "x"` are not flagged.
JS_INLINE = re.compile(r"(?<=[\s\"'\\])(on[a-z]+|style)\s*=\s*\\?[\"']|javascript:", re.I)


def _page(name):
    return (STATIC / name).read_text(encoding="utf-8")


def _csp_directives():
    for line in (ROOT / "nginx" / "default.conf").read_text(encoding="utf-8").splitlines():
        if "Content-Security-Policy" in line:
            policy = line.split('"', 2)[1]
            return {d.split()[0]: d.split()[1:] for d in policy.split(";") if d.strip()}
    raise AssertionError("nginx/default.conf sets no Content-Security-Policy")


def test_both_pages_exist():
    for name in PAGES:
        assert (STATIC / name).is_file(), name


def test_pages_have_no_inline_script_or_style_blocks():
    for name in PAGES:
        text = _page(name)
        assert "<style" not in text.lower(), f"{name} has an inline <style> block"
        script_tags = [t for t in TAG.findall(text) if t.lower().startswith("<script")]
        assert len(SCRIPT_OPEN.findall(text)) == len(script_tags), f"{name} has a script tag the scan did not see"
        for tag in script_tags:
            assert SRC.search(tag), f"{name} has an inline script: {tag}"


def test_pages_have_no_event_handler_or_style_attributes():
    for name in PAGES:
        for tag in TAG.findall(_page(name)):
            assert not EVENT_ATTR.search(tag), f"{name} has an inline event handler: {tag}"
            assert not STYLE_ATTR.search(tag), f"{name} has an inline style attribute: {tag}"


def test_static_files_the_pages_load_are_the_apps_own_files():
    for name in PAGES:
        text = _page(name)
        for ref in SRC.findall(text) + HREF.findall(text):
            if not ref.startswith("/static/"):
                continue  # links to outside the app are not in these pages
            assert (STATIC / ref[len("/static/"):]).is_file(), f"{name} loads a missing file: {ref}"
        for ref in SRC.findall(text):
            assert ref.startswith("/static/"), f"{name} loads a script from outside the app: {ref}"


def test_javascript_builds_no_inline_handlers_or_styles():
    for path in sorted(STATIC.glob("*.js")):
        assert not JS_INLINE.search(path.read_text(encoding="utf-8")), f"{path.name} builds inline markup"


def test_csp_allows_only_the_apps_own_scripts_and_styles():
    directives = _csp_directives()
    for name in ("default-src", "script-src", "style-src"):
        assert "'unsafe-inline'" not in directives.get(name, []), f"{name} must not allow 'unsafe-inline'"
        assert "'self'" in directives[name], name
    assert "'unsafe-eval'" not in directives["script-src"]


def test_the_pages_and_their_static_files_are_served(world):
    for page in ("/", "/vendor"):
        assert world.client.get(page).status_code == 200
    for name in ("app.css", "vendor.css", "utilities.css", "ciso.js", "index.js", "vendor.js"):
        r = world.client.get(f"/static/{name}")
        assert r.status_code == 200, name
