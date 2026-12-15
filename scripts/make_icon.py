"""assets/ altındaki simgeleri çizer. Gerekli: pip install pillow"""
from pathlib import Path
from PIL import Image, ImageDraw

OUT = Path(__file__).resolve().parent.parent / "assets"
S = 2048  # büyük çiz, küçült
BOLT = [(0.575, 0.13), (0.245, 0.545), (0.465, 0.545), (0.405, 0.87), (0.755, 0.425), (0.525, 0.425)]


def logo(top, bottom, size, scale=1.0):
    grad = Image.new("RGB", (1, S))
    for y in range(S):
        t = y / (S - 1)
        grad.putpixel((0, y), tuple(round(a + (b - a) * t) for a, b in zip(top, bottom)))
    mask = Image.new("L", (S, S), 0)
    ImageDraw.Draw(mask).rounded_rectangle((S * 0.03, S * 0.03, S * 0.97, S * 0.97), S * 0.23, fill=255)
    img = grad.resize((S, S)).convert("RGBA")
    img.putalpha(mask)
    d = ImageDraw.Draw(img)
    pts = [((0.5 + (x - 0.5) * scale) * S, (0.5 + (y - 0.5) * scale) * S) for x, y in BOLT]
    d.polygon(pts, fill="white")
    # Köşeleri yuvarlat.
    d.line(pts + pts[:2], fill="white", width=int(S * 0.035), joint="curve")
    return img.resize((size, size), Image.LANCZOS)


ON = ((255, 160, 40), (240, 84, 0))
OFF = ((150, 156, 166), (96, 101, 110))
OUT.mkdir(exist_ok=True)
sizes = [16, 20, 24, 32, 40, 48, 64, 128, 256]
# Küçük boyutlarda şimşek biraz büyük: okunaklı kalsın.
frames = [logo(*ON, n, 1.12 if n <= 32 else 1.0) for n in sizes]
frames[-1].save(OUT / "icon.ico", sizes=[(n, n) for n in sizes], append_images=frames[:-1])
frames[-1].save(OUT / "icon.png")
logo(*ON, 32, 1.12).save(OUT / "tray-on.png")
logo(*OFF, 32, 1.12).save(OUT / "tray-off.png")
