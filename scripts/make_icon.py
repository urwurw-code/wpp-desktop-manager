"""Генерирует иконку приложения (PNG и многоразмерный ICO) без внешних ресурсов."""

from __future__ import annotations

from pathlib import Path

from PIL import Image, ImageDraw

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "assets"
OUT.mkdir(parents=True, exist_ok=True)


def lerp(a, b, t):
    return tuple(int(a[i] + (b[i] - a[i]) * t) for i in range(3))


def make_icon(size: int = 1024) -> Image.Image:
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    # Градиентный фон со скруглением
    grad = Image.new("RGBA", (size, size))
    px = grad.load()
    for y in range(size):
        for x in range(size):
            t = (x + y) / (2 * size)
            if t < 0.55:
                c = lerp((125, 243, 195), (106, 174, 255), t / 0.55)
            else:
                c = lerp((106, 174, 255), (162, 148, 255), (t - 0.55) / 0.45)
            px[x, y] = (*c, 255)
    mask = Image.new("L", (size, size), 0)
    ImageDraw.Draw(mask).rounded_rectangle((24, 24, size - 24, size - 24), radius=230, fill=255)
    img.paste(grad, (0, 0), mask)
    draw = ImageDraw.Draw(img)
    # Стилизованная W
    pts = [
        (0.20 * size, 0.31 * size), (0.34 * size, 0.71 * size), (0.50 * size, 0.43 * size),
        (0.66 * size, 0.71 * size), (0.80 * size, 0.31 * size),
    ]
    draw.line(pts, fill=(7, 19, 31, 255), width=74, joint="curve")
    for x, y in (pts[0], pts[-1]):
        r = 37
        draw.ellipse((x - r, y - r, x + r, y + r), fill=(7, 19, 31, 255))
    return img.resize((size, size), Image.Resampling.LANCZOS)


def main() -> None:
    big = make_icon(1024)
    big.resize((512, 512), Image.Resampling.LANCZOS).save(OUT / "icon.png")
    sizes = [256, 128, 64, 48, 32, 24, 16]
    big.resize((256, 256), Image.Resampling.LANCZOS).save(OUT / "icon.ico", format="ICO", sizes=[(s, s) for s in sizes])
    print("saved", OUT / "icon.png", OUT / "icon.ico")


if __name__ == "__main__":
    main()

