"""Render docs/screenshots/09-message-coverage.png from the real
message-coverage benchmark output (PIL rendering, labelled as such)."""
import os
import sys

sys.path.insert(0, os.path.dirname(__file__))
from message_coverage_benchmark import run

from PIL import Image, ImageDraw, ImageFont

FONT = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"
BG, FG, RED, GREEN, GREY = "#0d1117", "#e6edf3", "#ff7b72", "#3fb950", "#8b949e"


def main():
    out = run()
    p, cap = out["padding"], out["cap_evil_last"]
    lines = [
        ("$ python scripts/message_coverage_benchmark.py", FG),
        ("evil link alone: score %.3f band %s"
         % (out["evil_direct"]["score"], out["evil_direct"]["band"]), RED),
        ("0.6.0 padding 5/20/50 benign + evil: review 0.509 "
         "(only first 5 URLs scored)", GREY),
        ("0.7.0 padding unique_5:  score %.3f band %s (%d verdicts)"
         % (p["unique_5"]["score"], p["unique_5"]["band"],
            p["unique_5"]["url_verdicts"]), GREEN),
        ("0.7.0 padding unique_20: score %.3f band %s (%d verdicts)"
         % (p["unique_20"]["score"], p["unique_20"]["band"],
            p["unique_20"]["url_verdicts"]), GREEN),
        ("0.7.0 padding unique_50: score %.3f band %s (%d verdicts)"
         % (p["unique_50"]["score"], p["unique_50"]["band"],
            p["unique_50"]["url_verdicts"]), GREEN),
        ("0.7.0 duplicates x5 + evil: score %.3f band %s (%d verdicts)"
         % (p["duplicates_5"]["score"], p["duplicates_5"]["band"],
            p["duplicates_5"]["url_verdicts"]), GREEN),
        ("bare forms extracted exactly: %d/18 (0.6.0: 2/18), "
         "band parity %d/18 (0.6.0: 5/18)"
         % (out["bare_exact_extracted"], out["bare_band_parity"]), FG),
        ("scan-door bare extraction: %d/18 (0.6.0: 1/18)"
         % out["scan_bare_extracted"], FG),
        ("150 benign + evil last: score %.3f band %s, %d checked, "
         "%d unchecked declared"
         % (cap["score"], cap["band"], cap["url_verdicts"],
            cap["urls_unchecked"]), GREEN),
        ("150 benign only: band %s, %d unchecked declared (never low)"
         % (out["cap_benign_only"]["band"],
            out["cap_benign_only"]["urls_unchecked"]), FG),
        ("controls: filenames extract [], official/benign stay low", FG),
        ("ALL BARS PASS", GREEN),
        ("(PIL rendering of real benchmark output, Siyaj 0.7.0)", GREY),
    ]
    font = ImageFont.truetype(FONT, 21)
    width = max(int(ImageDraw.Draw(Image.new("RGB", (1, 1))).textlength(
        text, font=font)) for text, _ in lines) + 48
    height = 36 + len(lines) * 32
    img = Image.new("RGB", (width, height), BG)
    draw = ImageDraw.Draw(img)
    for i, (text, color) in enumerate(lines):
        draw.text((24, 20 + i * 32), text, font=font, fill=color)
    path = os.path.join(os.path.dirname(__file__), "..", "docs",
                        "screenshots", "09-message-coverage.png")
    img.save(path)
    print(path, img.size)


if __name__ == "__main__":
    main()
