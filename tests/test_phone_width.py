#!/usr/bin/env python3
"""Every page fits a phone: the top bar and the shared page furniture.

WHY THIS EXISTS
    Reported on 30 November 2026: on a 375px phone the top bar's search box ran
    off the right of the screen on EVERY page. The input was 300px wide (360px
    while typing) and the bar never wrapped, so breadcrumbs, the three shortcut
    buttons and the box together came to about 665px. A sweep of the 35 sidebar
    pages then found 12 whose own content was wider than the phone, from four
    shared rules: the page's 40px sides (295px left for content), a page head
    that never wrapped its buttons, card grids whose columns could not be
    narrower than 300px and 560px, and a banner that could not wrap.

    The proof is a browser sweep at 375, 700, 1024 and 1440 (each page's
    scrollWidth against its width). This suite has no browser, so this reads
    the RULES the fix rests on out of app.css, comments stripped, so that a
    rule put back the old way fails here.

    ./.venv/bin/python tests/test_phone_width.py
"""
from __future__ import annotations

import pathlib
import re
import sys

CSS = (pathlib.Path(__file__).resolve().parent.parent / "static" / "app.css").read_text()
bad = 0


def check(what: str, cond: bool) -> None:
    global bad
    if not cond:
        bad += 1
        print(f"  FAIL {what}")


def blocks(text: str) -> list[tuple[str, str]]:
    """(selector or @rule, body) at the top level of `text`, braces matched."""
    out, i, n = [], 0, len(text)
    while i < n:
        j = text.find("{", i)
        if j < 0:
            break
        head, depth, k = text[i:j].strip(), 1, j + 1
        while k < n and depth:
            depth += {"{": 1, "}": -1}.get(text[k], 0)
            k += 1
        out.append((head.split(";")[-1].strip(), text[j + 1:k - 1]))
        i = k
    return out


def decls(body: str) -> dict:
    return {k.strip(): v.strip() for k, _, v in (d.partition(":") for d in body.split(";")) if v.strip()}


def rule(rules: list[tuple[str, str]], sel: str) -> dict:
    """The declarations of every rule whose selector list names `sel` exactly."""
    got = {}
    for head, body in rules:
        if sel in [s.strip() for s in head.split(",")]:
            got.update(decls(body))
    return got


def main() -> int:
    css = re.sub(r"/\*.*?\*/", "", CSS, flags=re.S)
    top = [(h, b) for h, b in blocks(css) if not h.startswith("@")]
    phone = [r for h, b in blocks(css) if re.fullmatch(r"@media\s*\(max-width:\s*640px\)", h) for r in blocks(b)]

    box, inp = rule(top, ".searchbox"), rule(top, ".searchbox input")
    focus = rule(top, ".searchbox input:focus")
    check(f"the search box gives way instead of overflowing: it shrinks, down to a floor ({box})",
          re.fullmatch(r"0 1 300px", box.get("flex", "")) is not None and box.get("min-width", "").endswith("px"))
    check(f"its input fills the box rather than carrying a width of its own ({inp.get('width')})",
          inp.get("width") == "100%")
    check(f"typing widens the box, not the input ({focus})", "width" not in focus)

    bar, pbox = rule(phone, ".topbar"), rule(phone, ".searchbox")
    check(f"on a phone the top bar wraps, with 16px sides ({bar})",
          bar.get("flex-wrap") == "wrap" and bar.get("padding", "").split()[-1] == "16px")
    check(f"and the search box takes a row of its own ({pbox})", pbox.get("flex", "").startswith("1 1 100%"))
    content = rule(phone, ".content").get("padding", "").split()
    check(f"the page has the same 16px sides on a phone ({content})", content[-1:] == ["16px"])
    check("a page head's buttons wrap under its title",
          rule(phone, ".page-head").get("flex-wrap") == "wrap"
          and rule(phone, ".page-head > div:not(:first-child)").get("flex-wrap") == "wrap")
    check("a banner wraps", rule(phone, ".flash").get("flex-wrap") == "wrap")

    for sel in (".hub-grid", ".clustercards"):
        cols = rule(top, sel).get("grid-template-columns", "")
        check(f"{sel}'s columns are never wider than the screen ({cols})",
              re.search(r"minmax\(min\(\d+px,\s*100%\)", cols) is not None)

    print("OK" if not bad else f"{bad} FAILED")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
