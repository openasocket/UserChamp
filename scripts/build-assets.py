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

Outputs (33 portrait-derived files):
  - Logos (512x512): logo{,-dark,-ray,-ray-dark,-rae,-rae-dark}.png
  - Badges (936x56 @2x -> 468x28 display): badge{,-dark,-ray,-ray-dark,-rae,-rae-dark}.png
  - Seals (660x316 @2x): seal{,-dark,-ray,-ray-dark,-rae,-rae-dark}.png
  - Icons: assets/icons/{icon-1024,icon-512,icon-192,apple-touch-icon,
    favicon-48x48,favicon-32x32,favicon-16x16,icon-ray-1024,icon-ray-512,
    icon-rae-1024,icon-rae-512}.png
  - Favicons ([16, 32, 48] PNG-in-ICO): favicon.ico, assets/favicon.ico,
    assets/icons/favicon-ray.ico, assets/icons/favicon-rae.ico
"""

import io
import os
import struct
import sys
from collections import deque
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
        "/System/Library/Fonts/SFNSMono.ttf",
        "/System/Library/Fonts/Menlo.ttc",
        "/System/Library/Fonts/Monaco.ttf",
        "/Library/Fonts/Courier New Bold.ttf",
    ]
    mac_reg = [
        "/System/Library/Fonts/SFNSMono.ttf",
        "/System/Library/Fonts/Menlo.ttc",
        "/System/Library/Fonts/Monaco.ttf",
        "/Library/Fonts/Courier New.ttf",
    ]
    candidates = (mac_bold if bold else mac_reg) + (linux_bold if bold else linux_reg) + (win_bold if bold else win_reg)
    for font_path in candidates:
        if os.path.exists(font_path):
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


def render_seal(clean_rgba: Image.Image, sticker_rgba: Image.Image, variant: str, theme: str) -> Image.Image:
    """
    Renders a crisp 2x retina (660x316) UserChamp verification seal card in
    Warm Hospitality Light or Night-Shift Dark palette.
    """
    W, H = 660, 316
    img = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)
    is_light = theme == "light"

    if variant == "ray":
        header_text = "SUPPORTED & VERIFIED WITH RESCUE RAY"
        headline = "RESCUE RAY FRONTLINE VERIFIED"
        footer_left = "openasocket/UserChamp"
        footer_right = "·  Rescue Ray · Triage & Repro Verifier"
    elif variant == "rae":
        header_text = "SUPPORTED & VERIFIED WITH RESCUE RAE"
        headline = "RESCUE RAE LIVING-KB VERIFIED"
        footer_left = "openasocket/UserChamp"
        footer_right = "·  Rescue Rae · Living KB & Churn Shield"
    else:
        header_text = "SUPPORTED & VERIFIED WITH USERCHAMP"
        headline = "RESCUE RAY / RAE VERIFIED"
        footer_left = "openasocket/UserChamp"
        footer_right = "·  Calm in the queue, ruthless on root causes"

    checks = [
        "✓ Empathetic-Not-Robotic: warm, direct, zero slop",
        "✓ Repro-Verified: confirmed in real code & logs",
        "✓ Trust-Boundary Safe: isolated, scrubbed, breaker-on",
        "✓ Closed-Loop: KB live & queued to .rainmaker-inbox",
    ]
    pill_text = "VERIFIED: EMPATHETIC   ·   REPRO-VERIFIED   ·   CLOSED-LOOP"

    if is_light:
        card_outer_bg = (255, 251, 245, 255)    # #FFFBF5 Warm Hospitality cream
        card_inner_bg = (247, 239, 227, 255)    # #F7EFE3 warm surface
        outer_border = (28, 25, 23, 255)        # #1C1917 espresso ink
        inner_border = (217, 119, 6, 155)       # #D97706 warm amber inner frame
        header_bg = (239, 228, 212, 255)        # #EFE4D4 warm stone header
        header_col = (28, 25, 23, 255)
        dot_col = (13, 148, 136, 255) if variant == "rae" else (217, 119, 6, 255)
        head_col = (28, 25, 23, 255)
        check_mark_col = (13, 148, 136, 255)    # #0D9488 calm teal
        check_text_col = (55, 48, 43, 255)
        pill_bg = (255, 248, 235, 255)
        pill_col = (180, 83, 9, 255)            # #B45309 deep amber
        divider_col = (214, 198, 178, 255)
        foot_left_col = (15, 118, 110, 255)     # #0F766E deep teal
        foot_right_col = (87, 83, 78, 255)      # #57534E muted
    else:
        card_outer_bg = (20, 18, 16, 255)       # #141210 Night-Shift obsidian
        card_inner_bg = (31, 27, 24, 255)       # #1F1B18 dark charcoal
        outer_border = (245, 158, 11, 255)      # #F59E0B amber glow
        inner_border = (45, 212, 191, 135)      # #2DD4BF teal accent line
        header_bg = (42, 37, 33, 255)           # #2A2521 ring track
        header_col = (251, 191, 36, 255)        # #FBBF24 warm amber
        dot_col = (45, 212, 191, 255) if variant == "rae" else (245, 158, 11, 255)
        head_col = (250, 245, 238, 255)         # #FAF5EE warm ivory
        check_mark_col = (45, 212, 191, 255)    # #2DD4BF teal highlight
        check_text_col = (218, 210, 200, 255)
        pill_bg = (38, 31, 22, 255)
        pill_col = (251, 191, 36, 255)
        divider_col = (68, 60, 54, 255)
        foot_left_col = (45, 212, 191, 255)
        foot_right_col = (168, 162, 158, 255)

    draw.rounded_rectangle([2, 2, W - 3, H - 3], radius=24, fill=card_outer_bg, outline=outer_border, width=3)
    draw.rounded_rectangle([8, 8, W - 9, H - 9], radius=20, fill=card_inner_bg, outline=inner_border, width=1)
    draw.rounded_rectangle([14, 14, W - 15, 56], radius=14, fill=header_bg)

    f_header = load_mono_font(16, bold=True)
    f_head = load_mono_font(19, bold=True)
    f_check = load_mono_font(12, bold=False)
    f_pill = load_mono_font(12, bold=True)
    f_foot_b = load_mono_font(12, bold=True)
    f_foot = load_mono_font(12, bold=False)

    def draw_crew_star(cx: int, cy: int, r_out: int, r_in: int, fill):
        pts = [
            (cx, cy - r_out),
            (cx + r_in, cy - r_in),
            (cx + r_out, cy),
            (cx + r_in, cy + r_in),
            (cx, cy + r_out),
            (cx - r_in, cy + r_in),
            (cx - r_out, cy),
            (cx - r_in, cy - r_in),
        ]
        draw.polygon(pts, fill=fill)

    hb = draw.textbbox((0, 0), header_text, font=f_header)
    hy = 14 + (42 - (hb[3] - hb[1])) // 2 - hb[1]
    draw_crew_star(34, 35, 8, 2, dot_col)
    draw.text((54, hy), header_text, fill=header_col, font=f_header)
    hdr_right = 54 + (hb[2] - hb[0])
    draw_crew_star(hdr_right + 20, 35, 8, 2, dot_col)
    draw.ellipse([W - 48, 25, W - 28, 45], fill=dot_col)

    avatar_src = clean_rgba if is_light else sticker_rgba
    char_size = 160
    char_resized = avatar_src.resize((char_size, char_size), Image.Resampling.LANCZOS)
    img.alpha_composite(char_resized, (16, 74))

    rx = 186
    draw.text((rx, 72), headline, fill=head_col, font=f_head)

    cy = 106
    for line in checks:
        draw.text((rx, cy), line[:1], fill=check_mark_col, font=f_check)
        draw.text((rx + 14, cy), line[1:], fill=check_text_col, font=f_check)
        cy += 25

    pill_box = [rx, 212, W - 22, 250]
    draw.rounded_rectangle(pill_box, radius=10, fill=pill_bg, outline=pill_col, width=2)
    pb = draw.textbbox((0, 0), pill_text, font=f_pill)
    px_text = rx + max(10, ((pill_box[2] - pill_box[0]) - (pb[2] - pb[0])) // 2)
    py_text = pill_box[1] + ((pill_box[3] - pill_box[1]) - (pb[3] - pb[1])) // 2 - pb[1]
    draw.text((px_text, py_text), pill_text, fill=pill_col, font=f_pill)

    draw.line([(24, 270), (W - 24, 270)], fill=divider_col, width=1)
    draw.text((24, 283), footer_left, fill=foot_left_col, font=f_foot_b)
    fb = draw.textbbox((24, 283), footer_left, font=f_foot_b)
    draw.text((fb[2] + 8, 283), footer_right, fill=foot_right_col, font=f_foot)

    return img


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

    # 2. Badges (936x56 @2x -> 468x28 display) & Seals (660x316 @2x)
    variant_layers = [
        ("default", "", ray_clean, ray_st),
        ("ray", "-ray", ray_clean, ray_st),
        ("rae", "-rae", rae_clean, rae_st),
    ]
    for vid, vsuffix, clean_img, st_img in variant_layers:
        for theme in ("light", "dark"):
            tsuffix = "-dark" if theme == "dark" else ""
            stem = f"{vsuffix}{tsuffix}"
            record_png(render_badge(clean_img, st_img, vid, theme), os.path.join(ASSETS, f"badge{stem}.png"))
            record_png(render_seal(clean_img, st_img, vid, theme), os.path.join(ASSETS, f"seal{stem}.png"))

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
