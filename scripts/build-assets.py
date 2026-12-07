#!/usr/bin/env python3
"""
Rebuild all UserChamp (Rescue Ray / Rescue Rae) derived brand PNG & ICO assets
from the refreshed Dec 7 Option B portraits (`assets/ray.png`, `assets/rae.png`,
`assets/ray-sticker.png`, `assets/rae-sticker.png`).

Dual Adaptive visual theme posture:
  - Warm Hospitality Light (default): #FFFBF5 cream canvas, #F7EFE3 warm surface,
    #1C1917 espresso ink, #D97706 warm amber, #0D9488 calm teal
  - Night-Shift Dark: #141210 obsidian slate, #1F1B18 charcoal surface,
    #FAF5EE warm ivory ink, #F59E0B amber glow, #2DD4BF teal highlight

Outputs (45 portrait-derived files):
  - Logos (512x512): logo{,-dark,-ray,-ray-dark,-rae,-rae-dark}.png
  - Badges (936x56 @2x -> 468x28 display): badge{,-dark,-ray,-ray-dark,-rae,-rae-dark}.png
  - Seals (512x512 serrated tax-stamp medallion, 2x supersampled):
    seal{,-light,-dark,-ray,-ray-light,-ray-dark,-rae,-rae-light,-rae-dark}.{png,svg}
  - Icons: assets/icons/{icon-1024,icon-512,icon-192,apple-touch-icon,
    favicon-48x48,favicon-32x32,favicon-16x16,icon-ray-1024,icon-ray-512,
    icon-rae-1024,icon-rae-512}.png
  - Favicons ([16, 32, 48] PNG-in-ICO): favicon.ico, assets/favicon.ico,
    assets/icons/favicon-ray.ico, assets/icons/favicon-rae.ico
"""

import base64
import io
import math
import os
import struct
import sys
from collections import deque
from xml.sax.saxutils import escape, quoteattr
from PIL import Image, ImageDraw, ImageFilter, ImageFont

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ASSETS = os.path.join(ROOT, "assets")
ICONS = os.path.join(ASSETS, "icons")


def load_mono_font(size: int, bold: bool = True) -> ImageFont.ImageFont:
    linux_bold = [
        "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationMono-Bold.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf",
        "/usr/share/fonts/truetype/ubuntu/UbuntuMono-B.ttf",
        "/usr/share/fonts/truetype/ubuntu/UbuntuMono-R.ttf",
    ]
    linux_reg = [
        "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationMono-Bold.ttf",
        "/usr/share/fonts/truetype/ubuntu/UbuntuMono-R.ttf",
        "/usr/share/fonts/truetype/ubuntu/UbuntuMono-B.ttf",
    ]
    win_bold = [
        "C:\\Windows\\Fonts\\consolab.ttf",
        "C:\\Windows\\Fonts\\consola.ttf",
        "C:\\Windows\\Fonts\\courbd.ttf",
        "C:\\Windows\\Fonts\\cour.ttf",
    ]
    win_reg = [
        "C:\\Windows\\Fonts\\consola.ttf",
        "C:\\Windows\\Fonts\\consolab.ttf",
        "C:\\Windows\\Fonts\\cour.ttf",
        "C:\\Windows\\Fonts\\courbd.ttf",
    ]
    mac_bold = [
        "/System/Library/Fonts/Menlo.ttc",
        "/System/Library/Fonts/SFNSMono.ttf",
        "/System/Library/Fonts/Monaco.ttf",
        "/Library/Fonts/Courier New Bold.ttf",
        "/System/Library/Fonts/Supplemental/Courier New Bold.ttf",
    ]
    mac_reg = [
        "/System/Library/Fonts/Menlo.ttc",
        "/System/Library/Fonts/SFNSMono.ttf",
        "/System/Library/Fonts/Monaco.ttf",
        "/Library/Fonts/Courier New.ttf",
        "/System/Library/Fonts/Supplemental/Courier New.ttf",
    ]
    candidates = (mac_bold if bold else mac_reg) + (linux_bold if bold else linux_reg) + (win_bold if bold else win_reg)
    for font_path in candidates:
        if os.path.exists(font_path):
            try:
                idx = 1 if (bold and font_path.endswith(".ttc")) else 0
                return ImageFont.truetype(font_path, size, index=idx)
            except OSError:
                try:
                    return ImageFont.truetype(font_path, size)
                except OSError:
                    continue
    return ImageFont.load_default()


def extract_portrait_layers(portrait_path: str, sticker_path: str, size: int = 512):
    """
    Returns (clean_rgba, sticker_rgba, light_bg_rgba) all tightly centered at `size x size`:
      - clean_rgba: transparent background portrait cutout (no white halo) for light surfaces
      - sticker_rgba: die-cut white-outline sticker on transparent background for dark surfaces
      - light_bg_rgba: crisp portrait on pure white background for light-mode logo.png
    """
    src = Image.open(portrait_path).convert("RGBA")
    w, h = src.size
    px = src.load()

    # Flood-fill exterior pure-white background from the 4 edges so interior highlights stay white
    visited = [[False] * w for _ in range(h)]
    q = deque()

    def is_bg_white(r: int, g: int, b: int) -> bool:
        return r > 236 and g > 236 and b > 236

    for x in range(w):
        for y in (0, h - 1):
            r, g, b, _ = px[x, y]
            if is_bg_white(r, g, b) and not visited[y][x]:
                visited[y][x] = True
                q.append((x, y))
    for y in range(h):
        for x in (0, w - 1):
            r, g, b, _ = px[x, y]
            if is_bg_white(r, g, b) and not visited[y][x]:
                visited[y][x] = True
                q.append((x, y))

    while q:
        cx, cy = q.popleft()
        for nx, ny in ((cx - 1, cy), (cx + 1, cy), (cx, cy - 1), (cx, cy + 1)):
            if 0 <= nx < w and 0 <= ny < h and not visited[ny][nx]:
                r, g, b, _ = px[nx, ny]
                if is_bg_white(r, g, b):
                    visited[ny][nx] = True
                    q.append((nx, ny))

    clean_full = Image.new("RGBA", (w, h), (255, 255, 255, 0))
    cpx = clean_full.load()
    min_x, min_y, max_x, max_y = w, h, 0, 0
    for y in range(h):
        row_v = visited[y]
        for x in range(w):
            if row_v[x]:
                continue
            r, g, b, a = px[x, y]
            lum = int(0.299 * r + 0.587 * g + 0.114 * b)
            cpx[x, y] = (lum, lum, lum, a)
            if x < min_x:
                min_x = x
            if x > max_x:
                max_x = x
            if y < min_y:
                min_y = y
            if y > max_y:
                max_y = y

    pad = int(max(max_x - min_x, max_y - min_y) * 0.06)
    cbox = (
        max(0, min_x - pad),
        max(0, min_y - pad),
        min(w, max_x + pad + 1),
        min(h, max_y + pad + 1),
    )
    cropped = clean_full.crop(cbox)
    cw, ch = cropped.size
    side = max(cw, ch)
    sq_clean = Image.new("RGBA", (side, side), (255, 255, 255, 0))
    sq_clean.paste(cropped, ((side - cw) // 2, (side - ch) // 2), cropped)
    clean_rgba = sq_clean.resize((size, size), Image.Resampling.LANCZOS)

    light_pre = Image.new("RGBA", (side, side), (255, 255, 255, 255))
    light_pre = Image.alpha_composite(light_pre, sq_clean)
    light_bg_rgba = light_pre.resize((size, size), Image.Resampling.LANCZOS)

    # Prefer curated Dec 7 die-cut sticker if present (preserves artist-tuned white contour)
    if os.path.exists(sticker_path):
        st_src = Image.open(sticker_path).convert("RGBA")
        sbbox = st_src.split()[3].getbbox()
        if sbbox:
            sw = sbbox[2] - sbbox[0]
            sh = sbbox[3] - sbbox[1]
            spad = int(max(sw, sh) * 0.04)
            sbox = (
                max(0, sbbox[0] - spad),
                max(0, sbbox[1] - spad),
                min(st_src.width, sbbox[2] + spad),
                min(st_src.height, sbbox[3] + spad),
            )
            scrop = st_src.crop(sbox)
            sside = max(scrop.width, scrop.height)
            sq_st = Image.new("RGBA", (sside, sside), (0, 0, 0, 0))
            sq_st.paste(scrop, ((sside - scrop.width) // 2, (sside - scrop.height) // 2), scrop)
            sticker_rgba = sq_st.resize((size, size), Image.Resampling.LANCZOS)
        else:
            sticker_rgba = st_src.resize((size, size), Image.Resampling.LANCZOS)
    else:
        alpha = clean_rgba.split()[3]
        blurred = alpha.filter(ImageFilter.GaussianBlur(radius=max(4, size // 64)))
        dilated = blurred.point(lambda p: 255 if p > 8 else 0).filter(ImageFilter.GaussianBlur(radius=1.2))
        sticker_rgba = Image.new("RGBA", (size, size), (255, 255, 255, 255))
        sticker_rgba.putalpha(dilated)
        sticker_rgba = Image.alpha_composite(sticker_rgba, clean_rgba)

    return clean_rgba, sticker_rgba, light_bg_rgba


def render_badge(clean_rgba: Image.Image, sticker_rgba: Image.Image, variant: str, theme: str) -> Image.Image:
    """
    Renders a crisp 2x retina (936x56 -> 468x28 display) GitHub repo / README pill badge
    in UserChamp's Warm Hospitality Light or Night-Shift Dark palette.
    """
    W, H = 936, 56
    img = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)
    is_light = theme == "light"

    if is_light:
        bg_left = (247, 239, 227, 255)      # #F7EFE3 warm hospitality surface
        bg_right = (255, 251, 245, 255)     # #FFFBF5 cream canvas
        border_col = (28, 25, 23, 230)      # #1C1917 espresso ink border
        divider_col = (217, 119, 6, 185)    # #D97706 amber divider
        title_col = (28, 25, 23, 255)       # #1C1917 espresso ink
        sep_col = (140, 128, 114, 255)
        dot_col = (13, 148, 136, 255) if variant == "rae" else (217, 119, 6, 255)
        c_teal = (15, 118, 110, 255)        # #0F766E deep calm teal
        c_amber = (180, 83, 9, 255)         # #B45309 deep warm amber
        c_rose = (190, 18, 60, 255)         # warm hospitality rose
    else:
        bg_left = (20, 18, 16, 255)         # #141210 obsidian slate
        bg_right = (31, 27, 24, 255)        # #1F1B18 dark charcoal surface
        border_col = (245, 158, 11, 225)    # #F59E0B amber glow border
        divider_col = (245, 158, 11, 200)
        title_col = (250, 245, 238, 255)    # #FAF5EE warm ivory ink
        sep_col = (168, 162, 158, 255)      # #A8A29E muted
        dot_col = (45, 212, 191, 255) if variant == "rae" else (245, 158, 11, 255)
        c_teal = (45, 212, 191, 255)        # #2DD4BF teal highlight
        c_amber = (251, 191, 36, 255)       # #FBBF24 warm amber glow
        c_rose = (251, 113, 133, 255)       # #FB7185 night rose

    if variant == "ray":
        title = "RESCUE RAY"
        divider_x = 244
        segments = [
            ("✓ ", c_teal),
            ("EMPATHETIC", c_teal),
            (" · ", sep_col),
            ("REPRO-VERIFIED", c_amber),
            (" · ", sep_col),
            ("CLOSED-LOOP", c_rose),
        ]
    elif variant == "rae":
        title = "RESCUE RAE"
        divider_x = 244
        segments = [
            ("✓ ", c_teal),
            ("LIVING KB", c_teal),
            (" · ", sep_col),
            ("CHURN SHIELD", c_amber),
            (" · ", sep_col),
            ("CLOSED-LOOP", c_rose),
        ]
    else:
        title = "USERCHAMP"
        divider_x = 232
        segments = [
            ("✓ ", c_teal),
            ("EMPATHETIC", c_teal),
            (" · ", sep_col),
            ("REPRO-VERIFIED", c_amber),
            (" · ", sep_col),
            ("CLOSED-LOOP", c_rose),
        ]

    # Rounded pill card + left accent panel
    draw.rounded_rectangle([1, 1, W - 2, H - 2], radius=12, fill=bg_right, outline=border_col, width=2)
    left_mask = Image.new("L", (W, H), 0)
    lm_draw = ImageDraw.Draw(left_mask)
    lm_draw.rounded_rectangle([2, 2, W - 3, H - 3], radius=11, fill=255)
    lm_draw.rectangle([divider_x, 0, W, H], fill=0)
    left_layer = Image.new("RGBA", (W, H), bg_left)
    img.paste(left_layer, (0, 0), left_mask)
    draw.line([(divider_x, 2), (divider_x, H - 3)], fill=divider_col, width=2)

    # Dec 7 portrait avatar on left
    avatar_src = clean_rgba if is_light else sticker_rgba
    head_h = 46
    head = avatar_src.resize((head_h, head_h), Image.Resampling.LANCZOS)
    img.alpha_composite(head, (12, (H - head_h) // 2))
    draw.ellipse([48, 37, 58, 47], fill=dot_col)

    font_title = load_mono_font(22, bold=True)
    font_seg = load_mono_font(19, bold=True)

    # Vertically center title & segments cleanly
    tb = draw.textbbox((0, 0), title, font=font_title)
    ty = (H - (tb[3] - tb[1])) // 2 - tb[1]
    draw.text((68, ty), title, fill=title_col, font=font_title)

    # Compute total width of right segments to center nicely inside right pane
    total_w = 0
    for text, _ in segments:
        sb = draw.textbbox((0, 0), text, font=font_seg)
        total_w += sb[2] - sb[0]
    right_pane_w = W - divider_x - 8
    cx = divider_x + max(18, (right_pane_w - total_w) // 2)
    sb_ref = draw.textbbox((0, 0), "EMPATHETIC", font=font_seg)
    sy = (H - (sb_ref[3] - sb_ref[1])) // 2 - sb_ref[1]
    for text, col in segments:
        draw.text((cx, sy), text, fill=col, font=font_seg)
        sb = draw.textbbox((cx, sy), text, font=font_seg)
        cx = sb[2]

    return img


def _star4_points(cx: float, cy: float, r_outer: float, r_inner: float) -> list[tuple[float, float]]:
    pts = []
    for i in range(8):
        ang = -math.pi / 2 + i * (math.pi / 4)
        r = r_outer if i % 2 == 0 else r_inner
        pts.append((cx + math.cos(ang) * r, cy + math.sin(ang) * r))
    return pts


def _rosette_points(
    cx: float, cy: float, r_outer: float, notches: int, tooth_depth: float
) -> list[tuple[float, float]]:
    pts = []
    total = notches * 2
    r_inner = r_outer - tooth_depth
    for i in range(total):
        ang = -math.pi / 2 + i * (2 * math.pi / total)
        r = r_outer if i % 2 == 0 else r_inner
        pts.append((cx + math.cos(ang) * r, cy + math.sin(ang) * r))
    return pts


def png_to_data_uri(img: Image.Image) -> str:
    buf = io.BytesIO()
    img.save(buf, format="PNG", optimize=True)
    return "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode("ascii")


def wrap_seal_svg_with_png(png_img: Image.Image, title: str, aria: str) -> str:
    uri = png_to_data_uri(png_img)
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="512" height="512" '
        f'viewBox="0 0 512 512" role="img" aria-label={quoteattr(aria)}>\n'
        f"  <title>{escape(title)}</title>\n"
        f'  <image href="{uri}" x="0" y="0" width="512" height="512"/>\n'
        f"</svg>\n"
    )


def render_seal(clean_rgba: Image.Image, sticker_rgba: Image.Image, variant: str, theme: str) -> Image.Image:
    """
    Build canonical 512x512 serrated tax-stamp verification medallion (2x supersampled)
    in UserChamp's Warm Hospitality Light or Night-Shift Dark palette.
    """
    _ = clean_rgba  # Canonical medallion always alpha-composites die-cut *-sticker.png over themed surface
    S = 2  # 2x supersampling -> 1024x1024 downsampled to 512x512 via LANCZOS
    W = H = 512 * S
    cx = cy = 256 * S

    img = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)
    is_light = theme == "light"
    is_rae = variant == "rae"

    if variant == "ray":
        top_label = "USERCHAMP · RESCUE RAY"
    elif variant == "rae":
        top_label = "USERCHAMP · RESCUE RAE"
    else:
        top_label = "USERCHAMP · RAY / RAE"
    bot_label = "3-GATE VERIFIED"

    if is_light:
        ground = (255, 251, 245, 255)      # #FFFBF5 Warm Hospitality Cream
        surface = (247, 239, 227, 255)     # #F7EFE3 Warm Parchment Surface
        ink = (28, 25, 23, 255)            # #1C1917 Espresso Ink
        amber = (217, 119, 6, 255)         # #D97706 Warm Amber
        teal = (13, 148, 136, 255)         # #0D9488 Calm Teal
        accent = teal if is_rae else amber
        accent2 = amber if is_rae else teal
        # WCAG AA >= 5.2:1 against #FFFFFF (#0F766E = 5.38:1, #B45309 = 5.29:1)
        ribbon_fill = (15, 118, 110, 255) if is_rae else (180, 83, 9, 255)
        rim_outline = (28, 25, 23, 64)
    else:
        ground = (20, 18, 16, 255)         # #141210 Night-Shift Obsidian
        surface = (31, 27, 24, 255)        # #1F1B18 Charcoal Surface
        ink = (250, 245, 238, 255)         # #FAF5EE Warm Ivory Ink
        amber = (245, 158, 11, 255)        # #F59E0B Amber Glow
        teal = (20, 184, 166, 255)         # #14B8A6 Deep Teal Glow
        teal_hi = (45, 212, 191, 255)      # #2DD4BF Teal Highlight
        accent = teal if is_rae else amber
        accent2 = amber if is_rae else teal_hi
        # WCAG AA >= 5.2:1 against #FFFFFF (#0F766E = 5.38:1, #B45309 = 5.29:1)
        ribbon_fill = (15, 118, 110, 255) if is_rae else (180, 83, 9, 255)
        rim_outline = (250, 245, 238, 55)

    # 1. Outer 36-tooth serrated tax-stamp rosette (rOuter=238, rInner=222, toothDepth=16)
    rosette = _rosette_points(cx, cy, 238 * S, 36, 16 * S)
    draw.polygon(rosette, fill=accent)

    # 2. Inner verification ring band
    r_band = 210 * S
    draw.ellipse([cx - r_band, cy - r_band, cx + r_band, cy + r_band], fill=ground)

    r_ring1 = 203 * S
    draw.ellipse([cx - r_ring1, cy - r_ring1, cx + r_ring1, cy + r_ring1], outline=accent2, width=5 * S)

    r_ring2 = 182 * S
    draw.ellipse([cx - r_ring2, cy - r_ring2, cx + r_ring2, cy + r_ring2], outline=accent, width=int(2.5 * S))

    # 3. 6 perimeter 4-point stars along open left/right verification ring arcs
    #    (2, 3, 4, 8, 9, 10 o'clock — zero clipping behind top/bottom pills)
    for i in (0, 1, 5, 6, 7, 11):
        ang = i * (2 * math.pi / 12)
        sx = cx + math.cos(ang) * (192.5 * S)
        sy = cy + math.sin(ang) * (192.5 * S)
        star_col = accent2 if i in (0, 6) else accent
        draw.polygon(_star4_points(sx, sy, 8.0 * S, 2.8 * S), fill=star_col)

    # 4. Centerpiece circular portrait medallion
    med_cx, med_cy = cx, 256 * S
    r_med = 156 * S
    draw.ellipse([med_cx - r_med, med_cy - r_med, med_cx + r_med, med_cy + r_med], fill=surface)

    # Clip canonical comic-ink die-cut sticker portrait to r=150 and alpha-composite
    # over themed `surface` fill (preserving warm parchment in light & charcoal in dark).
    r_clip = 150 * S
    portrait_layer = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    char_size = int(284 * S)
    char_resized = sticker_rgba.resize((char_size, char_size), Image.Resampling.LANCZOS)
    px = int(med_cx - char_size // 2)
    py = int(med_cy - char_size // 2 + 4 * S)
    portrait_layer.alpha_composite(char_resized, (px, py))

    clip_mask = Image.new("L", (W, H), 0)
    ImageDraw.Draw(clip_mask).ellipse(
        [med_cx - r_clip, med_cy - r_clip, med_cx + r_clip, med_cy + r_clip],
        fill=255,
    )
    r_ch, g_ch, b_ch, a_ch = portrait_layer.split()
    clipped_alpha = Image.composite(a_ch, Image.new("L", (W, H), 0), clip_mask)
    clipped_portrait = Image.merge("RGBA", (r_ch, g_ch, b_ch, clipped_alpha))
    img.alpha_composite(clipped_portrait)

    # Crisp 4.5px primary-accent outer rim + subtle 1.5px inner hairline
    draw.ellipse(
        [med_cx - r_med, med_cy - r_med, med_cx + r_med, med_cy + r_med],
        outline=accent,
        width=int(4.5 * S),
    )
    r_inner_rim = 149 * S
    draw.ellipse(
        [med_cx - r_inner_rim, med_cy - r_inner_rim, med_cx + r_inner_rim, med_cy + r_inner_rim],
        outline=rim_outline,
        width=int(1.5 * S),
    )

    # 5. Top identity pill: x=103..409 (w=306, h=40, rx=20), y=54..94
    top_w, top_h = 306 * S, 40 * S
    top_x = cx - top_w // 2
    top_y = 54 * S
    draw.rounded_rectangle(
        [top_x, top_y, top_x + top_w, top_y + top_h],
        radius=20 * S,
        fill=ground,
        outline=accent,
        width=3 * S,
    )
    f_top = load_mono_font(15 * S, bold=True)
    tb = draw.textbbox((0, 0), top_label, font=f_top)
    tw, th = tb[2] - tb[0], tb[3] - tb[1]
    draw.text(
        (cx - tw / 2 - tb[0], top_y + (top_h - th) / 2 - tb[1]),
        top_label,
        fill=ink,
        font=f_top,
    )

    # 6. Bottom verification ribbon pill: x=100..412 (w=312, h=44, rx=22), y=406..450
    bot_w, bot_h = 312 * S, 44 * S
    bot_x = cx - bot_w // 2
    bot_y = 406 * S
    draw.rounded_rectangle(
        [bot_x, bot_y, bot_x + bot_w, bot_y + bot_h],
        radius=22 * S,
        fill=ribbon_fill,
        outline=ground,
        width=int(3.5 * S),
    )
    f_bot = load_mono_font(16 * S, bold=True)
    bb = draw.textbbox((0, 0), bot_label, font=f_bot)
    bw, bh = bb[2] - bb[0], bb[3] - bb[1]
    check_w = 14 * S
    star_w = 14 * S
    gap = 11 * S
    total_w = check_w + gap + bw + gap + star_w
    start_x = cx - total_w / 2
    mid_y = bot_y + bot_h / 2

    # Geometric vector checkmark (left)
    ck_x = start_x
    draw.line(
        [
            (ck_x, mid_y + 1 * S),
            (ck_x + 4.5 * S, mid_y + 5.5 * S),
            (ck_x + 13 * S, mid_y - 5.5 * S),
        ],
        fill=(255, 255, 255, 255),
        width=int(2.8 * S),
        joint="curve",
    )
    # Centered bold uppercase monospace label
    text_x = start_x + check_w + gap
    draw.text(
        (text_x - bb[0], mid_y - bh / 2 - bb[1]),
        bot_label,
        fill=(255, 255, 255, 255),
        font=f_bot,
    )
    # Geometric vector 4-point star (right)
    star_cx = text_x + bw + gap + star_w / 2
    draw.polygon(_star4_points(star_cx, mid_y, 7.2 * S, 2.5 * S), fill=(255, 255, 255, 255))

    return img.resize((512, 512), Image.Resampling.LANCZOS)


def build_squircle_icon(sticker_rgba: Image.Image, size: int = 1024) -> Image.Image:
    """
    Crew dark squircle app icon (#0F1414 rounded tile + centered white die-cut portrait sticker).
    Matches the Dec 7 Option B icon style across UserChamp and sibling Crew repos.
    """
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)
    radius = int(size * 0.21)
    draw.rounded_rectangle([0, 0, size - 1, size - 1], radius=radius, fill=(15, 20, 20, 255))
    inner = int(size * 0.88)
    portrait = sticker_rgba.resize((inner, inner), Image.Resampling.LANCZOS)
    off = (size - inner) // 2
    img.alpha_composite(portrait, (off, off))
    return img


def save_clean_png(img: Image.Image, out_path: str) -> None:
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    img.save(out_path, format="PNG", optimize=True)


def encode_png_ico(master_icon: Image.Image, sizes=(16, 32, 48)) -> bytes:
    entries = []
    for dim in sizes:
        buf = io.BytesIO()
        master_icon.resize((dim, dim), Image.Resampling.LANCZOS).save(buf, format="PNG", optimize=True)
        entries.append((dim, dim, buf.getvalue()))

    header = struct.pack("<HHH", 0, 1, len(entries))
    offset = 6 + 16 * len(entries)
    directory = bytearray()
    payloads = bytearray()
    for w, h, data in entries:
        directory.extend(
            struct.pack(
                "<BBBBHHII",
                0 if w >= 256 else w,
                0 if h >= 256 else h,
                0,
                0,
                1,
                32,
                len(data),
                offset,
            )
        )
        payloads.extend(data)
        offset += len(data)
    return header + bytes(directory) + bytes(payloads)


def build_derived_portrait_assets():
    ray_portrait = os.path.join(ASSETS, "ray.png")
    ray_sticker = os.path.join(ASSETS, "ray-sticker.png")
    rae_portrait = os.path.join(ASSETS, "rae.png")
    rae_sticker = os.path.join(ASSETS, "rae-sticker.png")

    for req in (ray_portrait, rae_portrait):
        if not os.path.exists(req):
            raise FileNotFoundError(f"Missing required Dec 7 source portrait: {req}")

    os.makedirs(ASSETS, exist_ok=True)
    os.makedirs(ICONS, exist_ok=True)

    ray_clean, ray_st, ray_light = extract_portrait_layers(ray_portrait, ray_sticker, size=1024)
    rae_clean, rae_st, rae_light = extract_portrait_layers(rae_portrait, rae_sticker, size=1024)

    written = []

    def record_png(img: Image.Image, dest: str):
        save_clean_png(img, dest)
        written.append(dest)

    def record_bytes(data: bytes, dest: str):
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        with open(dest, "wb") as f:
            f.write(data)
        written.append(dest)

    # 1. Logos (512x512 — crisp >2x retina for 220px README display)
    ray_logo_light = ray_light.resize((512, 512), Image.Resampling.LANCZOS)
    ray_logo_dark = ray_st.resize((512, 512), Image.Resampling.LANCZOS)
    rae_logo_light = rae_light.resize((512, 512), Image.Resampling.LANCZOS)
    rae_logo_dark = rae_st.resize((512, 512), Image.Resampling.LANCZOS)

    record_png(ray_logo_light, os.path.join(ASSETS, "logo.png"))
    record_png(ray_logo_dark, os.path.join(ASSETS, "logo-dark.png"))
    record_png(ray_logo_light, os.path.join(ASSETS, "logo-ray.png"))
    record_png(ray_logo_dark, os.path.join(ASSETS, "logo-ray-dark.png"))
    record_png(rae_logo_light, os.path.join(ASSETS, "logo-rae.png"))
    record_png(rae_logo_dark, os.path.join(ASSETS, "logo-rae-dark.png"))

    # 2. Badges (936x56 @2x -> 468x28 display) & Canonical 512x512 Serrated Tax-Stamp Seals (PNG + SVG)
    #    UserChamp is Light-Identity: seal{,-ray,-rae}.{png,svg} = LIGHT default,
    #    seal{,-ray,-rae}-light.{png,svg} = LIGHT, seal{,-ray,-rae}-dark.{png,svg} = DARK.
    variant_layers = [
        ("default", "", "Rescue Ray / Rae", ray_clean, ray_st),
        ("ray", "-ray", "Rescue Ray", ray_clean, ray_st),
        ("rae", "-rae", "Rescue Rae", rae_clean, rae_st),
    ]
    for vid, vsuffix, vlabel, clean_img, st_img in variant_layers:
        for theme in ("light", "dark"):
            tsuffix = "-dark" if theme == "dark" else ""
            stem = f"{vsuffix}{tsuffix}"
            record_png(render_badge(clean_img, st_img, vid, theme), os.path.join(ASSETS, f"badge{stem}.png"))

            seal_img = render_seal(clean_img, st_img, vid, theme)
            theme_title = "Warm Hospitality Light" if theme == "light" else "Night-Shift Dark"
            seal_title = f"UserChamp {vlabel} Verification Seal — 3-Gate Verified ({theme_title})"
            seal_aria = (
                f"UserChamp {vlabel} 512x512 serrated tax-stamp verification seal ({theme_title}): "
                f"Empathetic-Not-Robotic, Repro-Verified, Closed-Loop"
            )
            seal_svg = wrap_seal_svg_with_png(seal_img, seal_title, seal_aria)

            record_png(seal_img, os.path.join(ASSETS, f"seal{stem}.png"))
            record_bytes(seal_svg.encode("utf-8"), os.path.join(ASSETS, f"seal{stem}.svg"))
            if theme == "light":
                # Explicit -light twin alongside Light-identity default
                light_stem = f"{vsuffix}-light"
                record_png(seal_img, os.path.join(ASSETS, f"seal{light_stem}.png"))
                record_bytes(seal_svg.encode("utf-8"), os.path.join(ASSETS, f"seal{light_stem}.svg"))

    # 3. App Icons & Multi-Resolution Favicons (from Dec 7 Rescue Ray & Rescue Rae stickers)
    ray_icon_1024 = build_squircle_icon(ray_st, 1024)
    rae_icon_1024 = build_squircle_icon(rae_st, 1024)

    record_png(ray_icon_1024, os.path.join(ICONS, "icon-1024.png"))
    record_png(ray_icon_1024.resize((512, 512), Image.Resampling.LANCZOS), os.path.join(ICONS, "icon-512.png"))
    record_png(ray_icon_1024.resize((192, 192), Image.Resampling.LANCZOS), os.path.join(ICONS, "icon-192.png"))
    record_png(ray_icon_1024.resize((180, 180), Image.Resampling.LANCZOS), os.path.join(ICONS, "apple-touch-icon.png"))
    record_png(ray_icon_1024.resize((48, 48), Image.Resampling.LANCZOS), os.path.join(ICONS, "favicon-48x48.png"))
    record_png(ray_icon_1024.resize((32, 32), Image.Resampling.LANCZOS), os.path.join(ICONS, "favicon-32x32.png"))
    record_png(ray_icon_1024.resize((16, 16), Image.Resampling.LANCZOS), os.path.join(ICONS, "favicon-16x16.png"))

    record_png(ray_icon_1024, os.path.join(ICONS, "icon-ray-1024.png"))
    record_png(ray_icon_1024.resize((512, 512), Image.Resampling.LANCZOS), os.path.join(ICONS, "icon-ray-512.png"))
    record_png(rae_icon_1024, os.path.join(ICONS, "icon-rae-1024.png"))
    record_png(rae_icon_1024.resize((512, 512), Image.Resampling.LANCZOS), os.path.join(ICONS, "icon-rae-512.png"))

    ray_ico = encode_png_ico(ray_icon_1024, sizes=(16, 32, 48))
    rae_ico = encode_png_ico(rae_icon_1024, sizes=(16, 32, 48))
    record_bytes(ray_ico, os.path.join(ROOT, "favicon.ico"))
    record_bytes(ray_ico, os.path.join(ASSETS, "favicon.ico"))
    record_bytes(ray_ico, os.path.join(ICONS, "favicon-ray.ico"))
    record_bytes(rae_ico, os.path.join(ICONS, "favicon-rae.ico"))

    return written


if __name__ == "__main__":
    files = build_derived_portrait_assets()
    print(f"Rebuilt {len(files)} portrait-derived UserChamp PNG/ICO assets from Dec 7 portraits.")
