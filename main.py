"""GUBA WhatsApp Guard - Android app (Kivy), v1.

Dark "security console" look: rounded cards, gradient buttons, vector icons drawn in code,
a risk meter for scan results, category sections on the home screen.
All logic lives in core.py (shared with the desktop tool and covered by test_core.py).
"""
from __future__ import annotations

import base64
import json
import math
import os
import re
import tempfile
import threading
import time
import zlib
from pathlib import Path
from urllib.parse import quote, unquote

from kivy.animation import Animation
from kivy.app import App
from kivy.clock import Clock
from kivy.core.clipboard import Clipboard
from kivy.core.text import DEFAULT_FONT, Label as CoreLabel, LabelBase
from kivy.core.window import Window
from kivy.graphics import Color, Ellipse, Line, Rectangle, RoundedRectangle
from kivy.graphics.texture import Texture
from kivy.metrics import dp, sp
from kivy.uix.behaviors import ButtonBehavior
from kivy.uix.boxlayout import BoxLayout
from kivy.uix.filechooser import FileChooserListView
from kivy.uix.gridlayout import GridLayout
from kivy.uix.label import Label
from kivy.uix.popup import Popup
from kivy.uix.scrollview import ScrollView
from kivy.uix.screenmanager import FadeTransition, Screen, ScreenManager, SlideTransition
from kivy.uix.slider import Slider
from kivy.uix.textinput import TextInput
from kivy.uix.widget import Widget
from kivy.utils import escape_markup, platform

import arfont
import core
import i18n

# ===================================================================== design tokens


def rgba(hex_color: str, alpha: float = 1.0) -> tuple:
    h = hex_color.lstrip("#")
    return (int(h[0:2], 16) / 255, int(h[2:4], 16) / 255, int(h[4:6], 16) / 255, alpha)


def _theme(**kw):
    return kw


_DARK_HEX = {"red": "ff6b6b", "orange": "ffa24d", "yellow": "ffd666", "green": "3ddc97",
             "cyan": "35e0ff", "grey": "8b95b3", "white": "e8ecf8"}
_BAD_GRAD = ("#DC2626", "#F43F5E")
_GOOD_GRAD = ("#16A34A", "#22C55E")

THEMES = {
    "Aurora": _theme(
        bg="#0B0F1A", surface="#121829", surface_hi="#1A2238", field="#0E1424", border="#263052",
        text="#E8ECF8", muted="#8B95B3", dim="#5C6685", accent="#35E0FF", brand_a="#6C4DFF", brand_b="#2D8CFF",
        good="#22C55E", warn="#F5B301", orange="#FF8A3D", bad="#EF4444", hero_top="#2B2380", hero_bottom="#10325A",
        glass="#121829", glass_border="#34406B", hero_border="#3B4A8F", soft="#B9C3E6", soft2="#C9D1EE",
        tiles=[("#FF4FD8", "#7A5CFF"), ("#7A5CFF", "#35A8FF"), ("#35A8FF", "#19E6D0"), ("#19E6D0", "#2BD67B"),
               ("#FFB454", "#FF6B6B"), ("#FF6B6B", "#FF4FD8")],
        orbs=("#6C4DFF", "#2D8CFF", "#FF4FD8"), orb_alpha=1.0, track=(1, 1, 1, .10),
        good_grad=_GOOD_GRAD, bad_grad=_BAD_GRAD, hex=_DARK_HEX),
    "Emerald": _theme(
        bg="#06100C", surface="#0C1A14", surface_hi="#13261D", field="#08140F", border="#1E3B2D",
        text="#E6F5EC", muted="#8AAE9A", dim="#587565", accent="#5CFFB0", brand_a="#059669", brand_b="#14B8A6",
        good="#22C55E", warn="#F5B301", orange="#FF8A3D", bad="#EF4444", hero_top="#0B4A34", hero_bottom="#0A2E3A",
        glass="#0C1A14", glass_border="#2C5A45", hero_border="#2F7D5E", soft="#B4DCC6", soft2="#C4E6D2",
        tiles=[("#84CC16", "#10B981"), ("#10B981", "#06B6D4"), ("#06B6D4", "#3B82F6"), ("#34D399", "#A3E635"),
               ("#FACC15", "#F97316"), ("#2DD4BF", "#22C55E")],
        orbs=("#10B981", "#06B6D4", "#84CC16"), orb_alpha=1.0, track=(1, 1, 1, .10),
        good_grad=("#059669", "#34D399"), bad_grad=_BAD_GRAD, hex=dict(_DARK_HEX, cyan="5cffb0", grey="8aae9a", white="e6f5ec")),
    "Crimson": _theme(
        bg="#12090B", surface="#1B1013", surface_hi="#26171B", field="#150B0E", border="#42212A",
        text="#F8E9EC", muted="#B38C95", dim="#7A5A62", accent="#FFB454", brand_a="#E11D48", brand_b="#F97316",
        good="#22C55E", warn="#F5B301", orange="#FF8A3D", bad="#FF4D6D", hero_top="#5B1230", hero_bottom="#4A1D10",
        glass="#1B1013", glass_border="#6B2B3A", hero_border="#8F3A4B", soft="#E6BEC6", soft2="#EBCBD2",
        tiles=[("#FB7185", "#E11D48"), ("#F97316", "#E11D48"), ("#FBBF24", "#F97316"), ("#E11D48", "#A855F7"),
               ("#F472B6", "#FB7185"), ("#FDBA74", "#F97316")],
        orbs=("#E11D48", "#F97316", "#A855F7"), orb_alpha=1.0, track=(1, 1, 1, .10),
        good_grad=_GOOD_GRAD, bad_grad=("#9F1239", "#E11D48"),
        hex=dict(_DARK_HEX, cyan="ffb454", grey="b38c95", white="f8e9ec")),
    "Ocean": _theme(
        bg="#06101A", surface="#0C1A28", surface_hi="#142638", field="#08141F", border="#1D3752",
        text="#E5F1FA", muted="#86A5BE", dim="#55728A", accent="#5EEAD4", brand_a="#0EA5E9", brand_b="#2563EB",
        good="#22C55E", warn="#F5B301", orange="#FF8A3D", bad="#EF4444", hero_top="#0B3B66", hero_bottom="#0B2A4A",
        glass="#0C1A28", glass_border="#2A4D70", hero_border="#2D6FA0", soft="#B4D2EA", soft2="#C4DCEE",
        tiles=[("#38BDF8", "#2563EB"), ("#2DD4BF", "#0EA5E9"), ("#60A5FA", "#818CF8"), ("#22D3EE", "#34D399"),
               ("#A78BFA", "#38BDF8"), ("#5EEAD4", "#3B82F6")],
        orbs=("#0EA5E9", "#2563EB", "#14B8A6"), orb_alpha=1.0, track=(1, 1, 1, .10),
        good_grad=_GOOD_GRAD, bad_grad=_BAD_GRAD, hex=dict(_DARK_HEX, cyan="5eead4", grey="86a5be", white="e5f1fa")),
    "Sunset": _theme(
        bg="#140B12", surface="#1D1019", surface_hi="#2A1824", field="#170B14", border="#47233C",
        text="#FBE9F1", muted="#B88CA6", dim="#7F5A72", accent="#FBBF24", brand_a="#F43F5E", brand_b="#A855F7",
        good="#22C55E", warn="#F5B301", orange="#FF8A3D", bad="#EF4444", hero_top="#5B1A55", hero_bottom="#3A1A5E",
        glass="#1D1019", glass_border="#6A2F5C", hero_border="#8A3F7A", soft="#E6BEDA", soft2="#EBCBE2",
        tiles=[("#F472B6", "#A855F7"), ("#FB923C", "#F43F5E"), ("#FBBF24", "#FB923C"), ("#A855F7", "#6366F1"),
               ("#F43F5E", "#F472B6"), ("#FDE047", "#FBBF24")],
        orbs=("#F43F5E", "#A855F7", "#FBBF24"), orb_alpha=1.0, track=(1, 1, 1, .10),
        good_grad=_GOOD_GRAD, bad_grad=_BAD_GRAD, hex=dict(_DARK_HEX, cyan="fbbf24", grey="b88ca6", white="fbe9f1")),
    "Arachne": _theme(
        bg="#0D0716", surface="#150E24", surface_hi="#1F1536", field="#100A1D", border="#3A2760",
        text="#F0E9FF", muted="#A596C8", dim="#6E5F94", accent="#C084FC", brand_a="#7C3AED", brand_b="#C026D3",
        good="#22C55E", warn="#F5B301", orange="#FF8A3D", bad="#F43F5E", hero_top="#3B1678", hero_bottom="#1E0F4A",
        glass="#150E24", glass_border="#4B2E85", hero_border="#6D3FC4", soft="#D6C6F5", soft2="#E1D4F9",
        tiles=[("#C026D3", "#7C3AED"), ("#7C3AED", "#4F46E5"), ("#A855F7", "#EC4899"), ("#6366F1", "#A855F7"),
               ("#EC4899", "#F43F5E"), ("#8B5CF6", "#22D3EE")],
        orbs=("#7C3AED", "#C026D3", "#4F46E5"), orb_alpha=1.0, track=(1, 1, 1, .10), art="web",
        good_grad=_GOOD_GRAD, bad_grad=("#BE123C", "#F43F5E"),
        hex=dict(_DARK_HEX, cyan="c084fc", grey="a596c8", white="f0e9ff")),
    "Snow": _theme(
        bg="#F3F5FB", surface="#FFFFFF", surface_hi="#E9EDF8", field="#F0F3FA", border="#D5DCEE",
        text="#141A2E", muted="#566080", dim="#8791AD", accent="#2563EB", brand_a="#6C4DFF", brand_b="#2D8CFF",
        good="#16A34A", warn="#D97706", orange="#EA580C", bad="#DC2626", hero_top="#DCE3FF", hero_bottom="#CFE6FF",
        glass="#FFFFFF", glass_border="#C9D2EA", hero_border="#B9C6EA", soft="#3A4468", soft2="#3A4468",
        tiles=[("#F43F9B", "#7A5CFF"), ("#7A5CFF", "#2D8CFF"), ("#2D8CFF", "#0FB5A0"), ("#0FB5A0", "#22A45D"),
               ("#F59E0B", "#EF4444"), ("#EF4444", "#F43F9B")],
        orbs=("#8B7BFF", "#7DB8FF", "#FFA6E6"), orb_alpha=.38, track=(0, 0, 0, .10),
        good_grad=_GOOD_GRAD, bad_grad=_BAD_GRAD,
        hex={"red": "d92d2d", "orange": "d9640f", "yellow": "b7791f", "green": "158a52",
             "cyan": "1d6fe0", "grey": "566080", "white": "141a2e"}),
}
THEME_ORDER = ["Aurora", "Arachne", "Emerald", "Crimson", "Ocean", "Sunset", "Snow"]
THEME = {"name": "Aurora", "art": ""}

# placeholders, filled by apply_theme() right below
BG = SURFACE = SURFACE_HI = FIELD_FILL = BORDER = TEXT = MUTED = DIM = ACCENT = BRAND_A = BRAND_B = (0, 0, 0, 1)
GOOD_C = WARN_C = ORANGE_C = BAD_C = HERO_TOP = HERO_BOTTOM = GLASS = GLASS_BORDER = HERO_BORDER = (0, 0, 0, 1)
SOFT = SOFT2 = (1, 1, 1, 1)
TRACK = (1, 1, 1, .1)
ORB_COLORS: list = []
ORB_ALPHA = 1.0
GOOD_GRAD = BAD_GRAD = ((0, 0, 0, 1), (0, 0, 0, 1))
TILE_GRADIENTS: list = []
HEX: dict = {}  # markup colors (strings) used inside labels


def apply_theme(name: str) -> str:
    """Switch the color tokens. Screens must be rebuilt afterwards to show the new colors."""
    global BG, SURFACE, SURFACE_HI, FIELD_FILL, BORDER, TEXT, MUTED, DIM, ACCENT, BRAND_A, BRAND_B
    global GOOD_C, WARN_C, ORANGE_C, BAD_C, HERO_TOP, HERO_BOTTOM, GLASS, GLASS_BORDER, HERO_BORDER
    global SOFT, SOFT2, TRACK, ORB_COLORS, ORB_ALPHA, GOOD_GRAD, BAD_GRAD
    name = name if name in THEMES else "Aurora"
    t = THEMES[name]
    BG, SURFACE, SURFACE_HI, FIELD_FILL, BORDER = (rgba(t[k]) for k in ("bg", "surface", "surface_hi", "field", "border"))
    TEXT, MUTED, DIM, ACCENT = (rgba(t[k]) for k in ("text", "muted", "dim", "accent"))
    BRAND_A, BRAND_B = rgba(t["brand_a"]), rgba(t["brand_b"])
    GOOD_C, WARN_C, ORANGE_C, BAD_C = (rgba(t[k]) for k in ("good", "warn", "orange", "bad"))
    HERO_TOP, HERO_BOTTOM = rgba(t["hero_top"]), rgba(t["hero_bottom"])
    GLASS, GLASS_BORDER, HERO_BORDER = rgba(t["glass"], .82), rgba(t["glass_border"]), rgba(t["hero_border"])
    SOFT, SOFT2 = rgba(t["soft"]), rgba(t["soft2"])
    TRACK, ORB_ALPHA = t["track"], t["orb_alpha"]
    ORB_COLORS[:] = [rgba(c) for c in t["orbs"]]
    GOOD_GRAD = (rgba(t["good_grad"][0]), rgba(t["good_grad"][1]))
    BAD_GRAD = (rgba(t["bad_grad"][0]), rgba(t["bad_grad"][1]))
    TILE_GRADIENTS[:] = [(rgba(a), rgba(b)) for a, b in t["tiles"]]
    HEX.clear()
    HEX.update(t["hex"])
    THEME["name"] = name
    THEME["art"] = t.get("art", "")
    Window.clearcolor = BG
    return name


def button_kinds() -> dict:
    return {"primary": (BRAND_A, BRAND_B), "good": GOOD_GRAD, "bad": BAD_GRAD}


apply_theme("Aurora")
Window.softinput_mode = "below_target"


# ================================================================ language helpers
APP = None  # set by GubaApp.build(); used by the settings screen to restyle the UI
AR_FAMILY = "GubaAr"
AR_READY = {"ok": False}


def ensure_ar_fonts(data_dir=None) -> tuple:
    """Write the embedded Arabic-capable font to disk once and register it as family 'GubaAr'."""
    folder = Path(data_dir or tempfile.gettempdir()) / "guba_fonts"
    folder.mkdir(parents=True, exist_ok=True)
    paths = []
    for name, blob in (("guba_ar.ttf", arfont.REGULAR), ("guba_ar_bold.ttf", arfont.BOLD)):
        p = folder / name
        if not p.exists() or p.stat().st_size < 1000:
            p.write_bytes(zlib.decompress(base64.b64decode(blob)))
        paths.append(str(p))
    LabelBase.register(AR_FAMILY, fn_regular=paths[0], fn_bold=paths[1])
    AR_READY["ok"] = True
    return tuple(paths)


def setup_font(arabic: bool, data_dir=None) -> None:
    """Arabic mode swaps the app-wide default font (Roboto has no Arabic letters)."""
    if arabic:
        reg, bold = ensure_ar_fonts(data_dir)
        LabelBase.register(DEFAULT_FONT, fn_regular=reg, fn_bold=bold)
    else:
        LabelBase.register(DEFAULT_FONT, "data/fonts/Roboto-Regular.ttf", "data/fonts/Roboto-Italic.ttf",
                           "data/fonts/Roboto-Bold.ttf", "data/fonts/Roboto-BoldItalic.ttf")


_measurers: dict = {}


def text_width(text: str, size: float = 14) -> float:
    m = _measurers.get(size)
    if m is None:
        m = _measurers[size] = CoreLabel(font_size=sp(size))
    return m.get_extents(text)[0]


def loc(text, size: float = 14) -> str:
    """Display form of a UI string: unchanged in English, translated + shaped + wrapped in Arabic."""
    text = str(text)
    if not i18n.is_ar():
        return text
    logical = i18n.tr(text)
    if not i18n.has_unshaped(logical):
        return logical
    return "\n".join(i18n.wrap(logical, lambda s_: text_width(s_, size), Window.width - dp(90)))


def shape_inplace(widget, value):
    """Text-change hook for single-line widgets (buttons, chips): shape Arabic that was assigned."""
    if getattr(widget, "_busy", False) or not i18n.is_ar() or "[" in value:
        return
    logical = i18n.tr(value)
    if i18n.has_unshaped(logical):
        widget._busy = True
        widget.text = i18n.visual_line(logical)
        widget._busy = False


def paint(text, color="white", bold=False):
    body = escape_markup(loc(text))
    if bold:
        body = f"[b]{body}[/b]"
    return f"[color={HEX.get(color, color)}]{body}[/color]"


def severity(score: int) -> tuple:
    """(name for paint(), rgba) for a 0-100 risk score."""
    if score >= 60:
        return "red", BAD_C
    if score >= 30:
        return "orange", ORANGE_C
    if score >= 10:
        return "yellow", WARN_C
    return "green", GOOD_C


def points_color(points):
    return "red" if points >= 30 else "orange" if points >= 15 else "yellow"


def bullet(color, text, bold=False):
    body = paint(text, "white", True) if bold else escape_markup(loc(text))
    if i18n.is_ar():  # right-to-left: the dot goes at the right end of the first line
        first, _, rest = body.partition("\n")
        return first + " " + paint("●", color) + (("\n" + rest) if rest else "")
    return paint("● ", color) + body


_textures: dict = {}


def gradient_texture(stops, vertical=False):
    """Smooth 64-step gradient texture. For vertical=True, stops[0] is the TOP color."""
    key = (tuple(tuple(c) for c in stops), vertical)
    tex = _textures.get(key)
    if tex is None:
        steps = 64
        colors = []
        for i in range(steps):
            t = i / (steps - 1) * (len(stops) - 1)
            a = min(int(t), len(stops) - 2)
            f = t - a
            colors.append(tuple(stops[a][k] + (stops[a + 1][k] - stops[a][k]) * f for k in range(4)))
        if vertical:
            colors.reverse()  # texture rows start at the bottom
        data = bytes(int(max(0.0, min(1.0, v)) * 255) for c in colors for v in c)
        tex = Texture.create(size=(1, steps) if vertical else (steps, 1), colorfmt="rgba")
        tex.blit_buffer(data, colorfmt="rgba", bufferfmt="ubyte")
        tex.mag_filter = tex.min_filter = "linear"
        _textures[key] = tex
    return tex


def web_art(screen):
    """Cobweb in the top corners plus a small spider on a thread. Drawn with plain lines, rebuilt on resize."""
    web = (.80, .66, 1.0)
    with screen.canvas.before:
        Color(*web, .20)
        groups = []
        for corner, rings, threads in ((1, 6, 7), (-1, 4, 5)):
            rad = [Line(points=[0, 0, 0, 0], width=dp(.8)) for _ in range(threads)]
            cir = [Line(points=[0, 0, 0, 0], width=dp(.7)) for _ in range(rings)]
            groups.append((corner, rings, threads, rad, cir))
        Color(*web, .30)
        thread = Line(points=[0, 0, 0, 0], width=dp(.8))
        Color(*web, .55)
        body = Ellipse(size=(dp(13), dp(17)))
        head = Ellipse(size=(dp(8), dp(8)))
        legs = [Line(points=[0, 0, 0, 0, 0, 0], width=dp(1.1), cap="round") for _ in range(8)]
        Color(1, 1, 1, 1)

    def sync(*_):
        w, h = screen.size
        if w <= 0 or h <= 0:
            return
        for corner, rings, threads, rad, cir in groups:
            ax = screen.x + (w if corner == 1 else 0)
            ay = screen.y + h
            reach = min(w, h) * (.55 if corner == 1 else .30)
            pts = []
            for i in range(threads):
                a = math.radians(180 + 90 * i / (threads - 1)) if corner == 1 else math.radians(270 + 90 * i / (threads - 1))
                pts.append((math.cos(a), math.sin(a)))
                rad[i].points = [ax, ay, ax + math.cos(a) * reach, ay + math.sin(a) * reach]
            for k in range(rings):
                r = reach * (k + 1) / rings
                line = []
                for i in range(threads):
                    line += [ax + pts[i][0] * r, ay + pts[i][1] * r]
                    if i < threads - 1:
                        mx, my = (pts[i][0] + pts[i + 1][0]) / 2, (pts[i][1] + pts[i + 1][1]) / 2
                        sag = .93
                        line += [ax + mx * r * sag, ay + my * r * sag]
                cir[k].points = line
        sx, top = screen.x + w * .74, screen.y + h
        sy = top - h * .052
        thread.points = [sx, top, sx, sy + dp(10)]
        body.pos = (sx - dp(6.5), sy - dp(8))
        head.pos = (sx - dp(4), sy + dp(6))
        for n, leg in enumerate(legs):
            side = -1 if n < 4 else 1
            j = n % 4
            by = sy + dp(2) - j * dp(3)
            leg.points = [sx + side * dp(5), by, sx + side * dp(15), by + dp(7) - j * dp(1), sx + side * dp(22), by - dp(7) - j * dp(2)]
    screen.bind(pos=sync, size=sync)
    sync()


def paint_background(screen, glow=None):
    """Flat background with a soft colored glow at the top."""
    glow = glow or HERO_TOP
    with screen.canvas.before:
        Color(*BG)
        base = Rectangle()
        Color(1, 1, 1, 1)
        top = Rectangle(texture=gradient_texture([glow, BG], vertical=True))

    def sync(*_):
        base.pos, base.size = screen.pos, screen.size
        top.size = (screen.width, screen.height * .42)
        top.pos = (screen.x, screen.y + screen.height * .58)
    screen.bind(pos=sync, size=sync)
    sync()
    if THEME.get("art") == "web":
        web_art(screen)


# ========================================================================== icons

def _poly(pts, lw, close=False):
    Line(points=[c for p in pts for c in p], width=lw, cap="round", joint="round", close=close)


def _glyph_link(P, s, lw):
    Line(rounded_rectangle=(*P(.10, .36), s * .46, s * .28, s * .14), width=lw)
    Line(rounded_rectangle=(*P(.44, .36), s * .46, s * .28, s * .14), width=lw)
    _poly([P(.36, .5), P(.64, .5)], lw)


def _glyph_mail(P, s, lw):
    Line(rounded_rectangle=(*P(.10, .24), s * .80, s * .52, s * .06), width=lw)
    _poly([P(.10, .72), P(.50, .46), P(.90, .72)], lw)


def _glyph_shield(P, s, lw):
    _poly([P(.5, .92), P(.84, .8), P(.84, .5), P(.5, .1), P(.16, .5), P(.16, .8)], lw, close=True)
    _poly([P(.34, .5), P(.46, .38), P(.68, .64)], lw)


def _glyph_key(P, s, lw):
    Line(circle=(*P(.28, .5), s * .17), width=lw)
    _poly([P(.45, .5), P(.9, .5)], lw)
    _poly([P(.72, .5), P(.72, .34)], lw)
    _poly([P(.86, .5), P(.86, .36)], lw)


def _glyph_lock(P, s, lw):
    Line(rounded_rectangle=(*P(.2, .12), s * .6, s * .42, s * .06), width=lw)
    _poly([P(.3, .54), P(.3, .66), P(.34, .78), P(.5, .88), P(.66, .78), P(.7, .66), P(.7, .54)], lw)
    _poly([P(.5, .26), P(.5, .38)], lw)


def _glyph_vault(P, s, lw):
    Line(rounded_rectangle=(*P(.12, .16), s * .76, s * .68, s * .08), width=lw)
    Line(circle=(*P(.5, .5), s * .16), width=lw)
    _poly([P(.5, .5), P(.62, .62)], lw)


def _glyph_search(P, s, lw):
    Line(circle=(*P(.42, .58), s * .24), width=lw)
    _poly([P(.6, .4), P(.88, .12)], lw)


def _glyph_hash(P, s, lw):
    _poly([P(.40, .16), P(.32, .84)], lw)
    _poly([P(.68, .16), P(.60, .84)], lw)
    _poly([P(.18, .36), P(.82, .36)], lw)
    _poly([P(.18, .64), P(.82, .64)], lw)


def _glyph_docwarn(P, s, lw):
    _poly([P(.22, .08), P(.22, .92), P(.62, .92), P(.8, .72), P(.8, .08)], lw, close=True)
    _poly([P(.51, .72), P(.51, .46)], lw)
    _poly([P(.51, .3), P(.51, .31)], lw * 1.3)


def _glyph_alert(P, s, lw):
    _poly([P(.5, .9), P(.92, .16), P(.08, .16)], lw, close=True)
    _poly([P(.5, .66), P(.5, .42)], lw)
    _poly([P(.5, .28), P(.5, .29)], lw * 1.3)


def _glyph_camera(P, s, lw):
    Line(rounded_rectangle=(*P(.08, .22), s * .84, s * .54, s * .08), width=lw)
    Line(circle=(*P(.5, .49), s * .15), width=lw)
    _poly([P(.34, .76), P(.40, .86), P(.60, .86), P(.66, .76)], lw)


def _glyph_sparkle(P, s, lw):
    _poly([P(.5, .92), P(.5, .08)], lw)
    _poly([P(.08, .5), P(.92, .5)], lw)
    _poly([P(.24, .24), P(.76, .76)], lw * .7)
    _poly([P(.24, .76), P(.76, .24)], lw * .7)


def _glyph_sliders(P, s, lw):
    for v, knob in ((.74, .68), (.5, .32), (.26, .6)):
        _poly([P(.14, v), P(.86, v)], lw)
        Line(circle=(*P(knob, v), s * .085), width=lw)


def _glyph_chat(P, s, lw):
    _poly([P(.12, .78), P(.88, .78), P(.88, .30), P(.50, .30), P(.30, .12), P(.30, .30), P(.12, .30)], lw, close=True)
    _poly([P(.30, .54), P(.70, .54)], lw)


def _glyph_clock(P, s, lw):
    Line(circle=(*P(.5, .5), s * .38), width=lw)
    _poly([P(.5, .5), P(.5, .74)], lw)
    _poly([P(.5, .5), P(.68, .40)], lw)


def _glyph_code(P, s, lw):
    _poly([P(.34, .72), P(.12, .5), P(.34, .28)], lw)
    _poly([P(.66, .72), P(.88, .5), P(.66, .28)], lw)
    _poly([P(.56, .8), P(.44, .2)], lw * .85)


def _glyph_globe(P, s, lw):
    Line(circle=(*P(.5, .5), s * .38), width=lw)
    Line(circle=(*P(.5, .5), s * .17), width=lw * .8)
    _poly([P(.12, .5), P(.88, .5)], lw * .8)
    _poly([P(.5, .12), P(.5, .88)], lw * .8)


def _glyph_radar(P, s, lw):
    Line(circle=(*P(.5, .5), s * .38), width=lw)
    Line(circle=(*P(.5, .5), s * .20), width=lw * .8)
    _poly([P(.5, .5), P(.76, .76)], lw)
    _poly([P(.62, .26), P(.62, .27)], lw * 1.5)


def _glyph_note(P, s, lw):
    Line(rounded_rectangle=(*P(.2, .12), s * .6, s * .76, s * .08), width=lw)
    for v in (.68, .52, .36):
        _poly([P(.34, v), P(.66, v)], lw * .9)


def _glyph_check(P, s, lw):
    Line(circle=(*P(.5, .5), s * .38), width=lw)
    _poly([P(.32, .5), P(.45, .36), P(.70, .64)], lw)


GLYPHS = {"link": _glyph_link, "mail": _glyph_mail, "shield": _glyph_shield, "key": _glyph_key,
          "lock": _glyph_lock, "vault": _glyph_vault, "search": _glyph_search, "hash": _glyph_hash,
          "docwarn": _glyph_docwarn, "alert": _glyph_alert, "camera": _glyph_camera,
          "sparkle": _glyph_sparkle, "cog": _glyph_sliders, "chat": _glyph_chat, "clock": _glyph_clock,
          "code": _glyph_code, "globe": _glyph_globe, "radar": _glyph_radar, "note": _glyph_note,
          "check": _glyph_check}


class Icon(Widget):
    """A vector glyph, optionally on a rounded gradient tile."""

    def __init__(self, kind, tile=True, colors=(BRAND_A, BRAND_B), fg=(1, 1, 1, 1), px=40, **kw):
        kw.setdefault("size_hint", (None, None))
        kw.setdefault("size", (dp(px), dp(px)))
        super().__init__(**kw)
        self.kind, self.tile, self.colors, self.fg = kind, tile, colors, fg
        self.bind(pos=self._draw, size=self._draw)
        self._draw()

    def _draw(self, *_):
        self.canvas.clear()
        side = min(self.width, self.height)
        if side <= 0:
            return
        x0, y0 = self.center_x - side / 2, self.center_y - side / 2
        with self.canvas:
            if self.tile:
                Color(1, 1, 1, 1)
                RoundedRectangle(texture=gradient_texture(list(self.colors)), pos=(x0, y0), size=(side, side),
                                 radius=[side * .30])
            Color(*self.fg)
            pad = .24 if self.tile else .06
            gs = side * (1 - 2 * pad)
            gx, gy = x0 + side * pad, y0 + side * pad
            GLYPHS[self.kind](lambda u, v: (gx + u * gs, gy + v * gs), gs, max(dp(1.4), side * .055))


class IconButton(ButtonBehavior, Icon):
    def __init__(self, kind, **kw):
        super().__init__(kind=kind, **kw)


class BackButton(ButtonBehavior, Widget):
    def __init__(self, **kw):
        kw.setdefault("size_hint", (None, None))
        kw.setdefault("size", (dp(44), dp(44)))
        super().__init__(**kw)
        self.bind(pos=self._draw, size=self._draw, state=self._draw)

    def _draw(self, *_):
        self.canvas.clear()
        with self.canvas:
            Color(*(SURFACE_HI if self.state == "down" else SURFACE))
            RoundedRectangle(pos=self.pos, size=self.size, radius=[dp(14)])
            Color(*BORDER)
            Line(rounded_rectangle=(self.x, self.y, self.width, self.height, dp(14)), width=1)
            Color(*TEXT)
            cx, cy, r = self.center_x, self.center_y, dp(7)
            Line(points=[cx + r * .5, cy + r, cx - r * .5, cy, cx + r * .5, cy - r], width=dp(1.8), cap="round", joint="round")


# ======================================================================= widgets

class Txt(Label):
    """Wrapping label that sizes itself to its text (markup on)."""

    def __init__(self, text="", size=14, color=None, bold=False, halign="left", **kw):
        kw.setdefault("size_hint_y", None)
        if i18n.is_ar() and halign == "left":
            halign = "right"
        self._size, self._busy, self._logical, self._shown = size, False, None, None
        super().__init__(text=text, font_size=sp(size), color=color or TEXT, bold=bold, halign=halign,
                         valign="top", markup=True, **kw)
        self.bind(width=lambda w, v: setattr(w, "text_size", (v, None)),
                  texture_size=lambda w, v: setattr(w, "height", v[1] + dp(2)))
        self.bind(text=self._on_text, width=self._on_width)
        self._on_text(self, self.text)

    def _on_text(self, _w, value):
        if self._busy or not i18n.is_ar() or value == self._shown:
            return
        self._logical = None
        if "[" in value:  # markup text is shaped by paint()
            return
        logical = i18n.tr(value)
        if i18n.has_unshaped(logical):
            self._logical = logical
            self._rewrap()

    def _on_width(self, *_):
        if self._logical is not None and self.text == self._shown:
            self._rewrap()

    def _rewrap(self):
        room = self.width - dp(6)
        lines = i18n.wrap(self._logical, lambda s_: text_width(s_, self._size), room if room > dp(40) else 10 ** 6)
        self._shown = "\n".join(lines)
        self._busy = True
        self.text = self._shown
        self._busy = False


class Card(GridLayout):
    """Rounded container. Grows with its content unless auto_height=False."""

    def __init__(self, fill=None, border=None, radius=18, gradient=None, auto_height=True, **kw):
        fill, border = fill or SURFACE, border or BORDER
        kw.setdefault("cols", 1)
        kw.setdefault("size_hint_y", None)
        kw.setdefault("padding", dp(16))
        kw.setdefault("spacing", dp(12))
        super().__init__(**kw)
        self.fill, self._radius = fill, dp(radius)
        if auto_height:
            self.bind(minimum_height=self.setter("height"))
        with self.canvas.before:
            if gradient:
                Color(1, 1, 1, 1)
                self._bg = RoundedRectangle(texture=gradient_texture(list(gradient), vertical=True), radius=[self._radius])
                self._fc = None
            else:
                self._fc = Color(*fill)
                self._bg = RoundedRectangle(radius=[self._radius])
            self._bc = Color(*border)
            self._ln = Line(rounded_rectangle=(0, 0, 1, 1, self._radius), width=1)
        self.bind(pos=self._sync, size=self._sync)

    def _sync(self, *_):
        self._bg.pos, self._bg.size = self.pos, self.size
        self._ln.rounded_rectangle = (self.x, self.y, self.width, self.height, self._radius)


class GradientButton(ButtonBehavior, Label):
    """Primary action buttons (gradient) and secondary ghost buttons."""

    def __init__(self, text, on_press=None, kind="primary", **kw):
        kw.setdefault("size_hint_y", None)
        kw.setdefault("height", dp(50))
        kinds = button_kinds()
        self._busy = False
        super().__init__(text=text, bold=True, font_size=sp(15), color=(1, 1, 1, 1) if kind in kinds else TEXT,
                         halign="center", valign="middle", **kw)
        r = dp(14)
        self._r = r
        grad = kinds.get(kind)
        with self.canvas.before:
            if grad:
                Color(1, 1, 1, 1)
                self._bg = RoundedRectangle(texture=gradient_texture(list(grad)), radius=[r])
            else:
                Color(*SURFACE_HI)
                self._bg = RoundedRectangle(radius=[r])
            self._dim_color = Color(0, 0, 0, 0)
            self._dim = RoundedRectangle(radius=[r])
        if not grad:
            with self.canvas.after:
                Color(*BORDER)
                self._ln = Line(rounded_rectangle=(0, 0, 1, 1, r), width=1)
        else:
            self._ln = None
        self.bind(pos=self._sync, size=self._sync, state=self._press)
        self.bind(size=lambda w, v: setattr(w, "text_size", v))
        self.bind(text=shape_inplace)
        shape_inplace(self, self.text)
        if on_press:
            self.bind(on_release=lambda *_: on_press())

    def _sync(self, *_):
        for shape in (self._bg, self._dim):
            shape.pos, shape.size = self.pos, self.size
        if self._ln is not None:
            self._ln.rounded_rectangle = (self.x, self.y, self.width, self.height, self._r)

    def _press(self, *_):
        self._dim_color.rgba = (0, 0, 0, .28 if self.state == "down" else 0)


class Field(TextInput):
    """Rounded input with a focus ring."""

    def __init__(self, hint="", password=False, multiline=False, height=None, **kw):
        kw.setdefault("size_hint_y", None)
        if i18n.is_ar():
            kw.setdefault("halign", "right")
        super().__init__(hint_text=loc(hint, 15), password=password, multiline=multiline, height=height or dp(50),
                         background_normal="", background_active="", background_disabled_normal="",
                         background_color=(0, 0, 0, 0), foreground_color=TEXT, cursor_color=ACCENT,
                         hint_text_color=DIM, font_size=sp(15), padding=(dp(14), dp(14)), **kw)
        self._r = dp(12)
        with self.canvas.before:
            Color(*FIELD_FILL)
            self._bg = RoundedRectangle(radius=[self._r])
            self._ring = Color(*BORDER)
            self._ln = Line(rounded_rectangle=(0, 0, 1, 1, self._r), width=1)
        self.bind(pos=self._sync, size=self._sync, focus=self._focus)

    def _sync(self, *_):
        self._bg.pos, self._bg.size = self.pos, self.size
        self._ln.rounded_rectangle = (self.x, self.y, self.width, self.height, self._r)

    def _focus(self, _w, focused):
        self._ring.rgba = ACCENT if focused else BORDER


class Chip(Label):
    """Small colored status pill."""

    def __init__(self, **kw):
        super().__init__(size_hint=(None, None), height=dp(26), width=dp(60), font_size=sp(11), bold=True, **kw)
        with self.canvas.before:
            self._c = Color(1, 1, 1, .12)
            self._bg = RoundedRectangle(radius=[dp(13)])
        self._busy = False
        self.bind(pos=self._sync, size=self._sync,
                  texture_size=lambda w, v: setattr(w, "width", v[0] + dp(26)))
        self.bind(text=shape_inplace)

    def _sync(self, *_):
        self._bg.pos, self._bg.size = self.pos, self.size

    def set(self, text, color):
        self.text, self.color = text, color
        self._c.rgba = (color[0], color[1], color[2], .24)


class Bar(Widget):
    def __init__(self, **kw):
        kw.setdefault("size_hint_y", None)
        kw.setdefault("height", dp(10))
        super().__init__(**kw)
        self.frac, self.col = 0.0, GOOD_C
        self.bind(pos=self._draw, size=self._draw)

    def set(self, frac, color):
        self.frac, self.col = max(0.0, min(1.0, frac)), color
        self._draw()

    def _draw(self, *_):
        self.canvas.clear()
        h = self.height
        with self.canvas:
            Color(*SURFACE_HI)
            RoundedRectangle(pos=self.pos, size=self.size, radius=[h / 2])
            if self.frac > 0:
                Color(*self.col)
                RoundedRectangle(pos=self.pos, size=(max(h, self.width * self.frac), h), radius=[h / 2])


class RiskMeter(GridLayout):
    """Big score, verdict chip and a colored bar."""
    HEIGHT = dp(74) + dp(12)

    def __init__(self, **kw):
        super().__init__(cols=1, size_hint_y=None, height=self.HEIGHT, spacing=dp(10),
                         padding=(0, 0, 0, dp(12)), **kw)
        row = BoxLayout(size_hint_y=None, height=dp(54), spacing=dp(14))
        self.score = Label(markup=True, size_hint_x=None, width=dp(118), halign="left", valign="middle")
        self.score.bind(size=lambda w, v: setattr(w, "text_size", v))
        side = BoxLayout(orientation="vertical", spacing=dp(4))
        self.chip = Chip()
        chip_row = BoxLayout(size_hint_y=None, height=dp(28))
        chip_row.add_widget(self.chip)
        chip_row.add_widget(Widget())
        self.caption = Txt("risk score", size=12, color=MUTED)
        side.add_widget(Widget())
        side.add_widget(chip_row)
        side.add_widget(self.caption)
        row.add_widget(self.score)
        row.add_widget(side)
        self.bar = Bar()
        self.add_widget(row)
        self.add_widget(self.bar)

    def set(self, score, label, caption="risk score", higher_is_better=False):
        name, col = severity(100 - score if higher_is_better else score)
        self.score.text = (f"[size={int(sp(40))}][b][color={HEX[name]}]{score}[/color][/b][/size]"
                           f"[size={int(sp(15))}][color={HEX['grey']}] /100[/color][/size]")
        self.chip.set(i18n.tr(str(label)).upper(), col)
        self.caption.text = caption
        self.bar.set(score / 100, col)


class ResultCard(Card):
    """Result area: optional risk meter + markup text. Starts with a muted hint."""

    def __init__(self, **kw):
        kw.setdefault("spacing", 0)
        super().__init__(**kw)
        self.meter = RiskMeter()
        self.slot = GridLayout(cols=1, size_hint_y=None)
        self.slot.bind(minimum_height=self.slot.setter("height"))
        self.add_widget(self.slot)
        self.out = Txt("", size=14, line_height=1.3)
        self.add_widget(self.out)

    def _meter_visible(self, on):
        if on and self.meter.parent is None:
            self.slot.add_widget(self.meter)
        elif not on and self.meter.parent is not None:
            self.slot.remove_widget(self.meter)

    def show(self, lines, meter=None):
        self._meter_visible(meter is not None)
        if meter is not None:
            self.meter.set(*meter)
        self.out.color = TEXT
        self.out.text = "\n".join(lines)

    def message(self, text, color="grey"):
        self._meter_visible(False)
        if i18n.is_ar() and i18n.has_unshaped(i18n.tr(str(text))):
            # plain text lets Txt wrap Arabic correctly; the color moves to the widget
            self.out.color = rgba("#" + HEX.get(color, HEX["grey"]))
            self.out.text = str(text)
            return
        self.out.color = TEXT
        self.out.text = paint(text, color)


def panel(*widgets):
    card = Card()
    for w in widgets:
        card.add_widget(w)
    return card


def run_bg(work, done):
    """Run work() in a thread, then call done(result, error) on the UI thread."""
    def target():
        try:
            result, error = work(), None
        except Exception as e:  # shown to the user, never crashes the app
            result, error = None, e
        Clock.schedule_once(lambda dt: done(result, error))
    threading.Thread(target=target, daemon=True).start()


def start_folder():
    for p in ("/storage/emulated/0", str(Path.home()), "/"):
        if os.path.isdir(p):
            return p
    return "/"


class PathRow(BoxLayout):
    """Text field + Browse button that opens a file / folder chooser."""

    def __init__(self, hint="Path", folders=False, **kw):
        super().__init__(orientation="horizontal", size_hint_y=None, height=dp(50), spacing=dp(8), **kw)
        self.folders = folders
        self.field = Field(hint)
        self.add_widget(self.field)
        self.add_widget(GradientButton("Browse", self.browse, kind="ghost", size_hint_x=None, width=dp(92)))

    @property
    def path(self):
        return self.field.text.strip().strip("'\"")

    def browse(self):
        chooser = FileChooserListView(path=start_folder(), dirselect=self.folders)
        box = BoxLayout(orientation="vertical", spacing=dp(8), padding=dp(8))
        box.add_widget(chooser)
        row = BoxLayout(size_hint_y=None, height=dp(50), spacing=dp(8))
        popup = Popup(title=loc("Choose a folder" if self.folders else "Choose a file"),
                      content=box, size_hint=(0.96, 0.9), separator_color=ACCENT)

        def choose():
            if chooser.selection:
                self.field.text = chooser.selection[0]
            elif self.folders:
                self.field.text = chooser.path
            popup.dismiss()

        row.add_widget(GradientButton("Select", choose, kind="good"))
        row.add_widget(GradientButton("Cancel", popup.dismiss, kind="ghost"))
        box.add_widget(row)
        popup.open()


_radials: dict = {}


def radial_texture(rgb):
    """Soft round glow (color fades to transparent at the edge)."""
    key = tuple(round(v, 3) for v in rgb[:3])
    tex = _radials.get(key)
    if tex is None:
        n = 64
        r, g, b = (int(v * 255) for v in rgb[:3])
        buf = bytearray()
        for j in range(n):
            for i in range(n):
                d = math.hypot((i + .5) / n * 2 - 1, (j + .5) / n * 2 - 1)
                buf += bytes((r, g, b, int(max(0.0, 1 - d) ** 2 * 255)))
        tex = Texture.create(size=(n, n), colorfmt="rgba")
        tex.blit_buffer(bytes(buf), colorfmt="rgba", bufferfmt="ubyte")
        tex.mag_filter = tex.min_filter = "linear"
        _radials[key] = tex
    return tex


class Aurora(Widget):
    """Soft colored glows that drift slowly. Call start()/stop() when the screen shows/hides."""
    LAYOUT = [(.95, .86, .0, .60), (.85, .12, 2.1, .50), (.60, .52, 4.2, .28)]

    def __init__(self, animate=True, **kw):
        super().__init__(**kw)
        self.animate, self.t, self._ev = animate, 0.0, None
        self.bind(pos=self._draw, size=self._draw)

    def _draw(self, *_):
        self.canvas.clear()
        w, h = self.size
        if w <= 0 or h <= 0:
            return
        with self.canvas:
            for col, (scale, ybase, phase, alpha) in zip(ORB_COLORS, self.LAYOUT):
                alpha *= ORB_ALPHA
                r = max(w, h) * scale
                cx = self.x + w * (.5 + .34 * math.sin(self.t * .30 + phase))
                cy = self.y + h * (ybase + .05 * math.cos(self.t * .45 + phase))
                Color(1, 1, 1, alpha)
                Ellipse(texture=radial_texture(col), pos=(cx - r / 2, cy - r / 2), size=(r, r))

    def start(self):
        if self.animate and self._ev is None:
            self._ev = Clock.schedule_interval(self._tick, 1 / 20)

    def stop(self):
        if self._ev is not None:
            self._ev.cancel()
            self._ev = None

    def _tick(self, dt):
        self.t += dt
        self._draw()


class PulseLogo(Widget):
    """Shield logo with a softly pulsing halo."""

    def __init__(self, **kw):
        kw.setdefault("size_hint", (None, None))
        kw.setdefault("size", (dp(150), dp(150)))
        super().__init__(**kw)
        self.icon = Icon("shield", px=84, colors=(BRAND_A, BRAND_B))
        self.add_widget(self.icon)
        self.t, self._ev = 0.0, None
        self.bind(pos=self._draw, size=self._draw)

    def _draw(self, *_):
        self.icon.center = self.center
        self.canvas.before.clear()
        k = 1 + .07 * math.sin(self.t * 2.0)
        with self.canvas.before:
            r = self.width * k
            Color(1, 1, 1, .95)
            Ellipse(texture=radial_texture(BRAND_A), pos=(self.center_x - r / 2, self.center_y - r / 2), size=(r, r))
            Color(ACCENT[0], ACCENT[1], ACCENT[2], .30 + .12 * math.sin(self.t * 2.0))
            rr = dp(54) * k
            Line(circle=(self.center_x, self.center_y, rr), width=dp(1.2))

    def start(self):
        if self._ev is None:
            self._ev = Clock.schedule_interval(self._tick, 1 / 20)

    def stop(self):
        if self._ev is not None:
            self._ev.cancel()
            self._ev = None

    def _tick(self, dt):
        self.t += dt
        self._draw()


class Ring(Widget):
    """Circular progress with centered text. set() animates the arc."""

    def __init__(self, thickness=9, **kw):
        kw.setdefault("size_hint", (None, None))
        kw.setdefault("size", (dp(104), dp(104)))
        super().__init__(**kw)
        self.thick, self.value, self.col = dp(thickness), 0.0, ACCENT
        self.label = Label(markup=True, halign="center", valign="middle")
        self.add_widget(self.label)
        self.bind(pos=self._draw, size=self._draw)

    def set(self, frac, color, text):
        self.col = color
        self.label.text = text
        Animation.cancel_all(self, "value")
        anim = Animation(value=max(0.0, min(1.0, frac)), duration=.9, t="out_cubic")
        anim.bind(on_progress=lambda *_: self._draw())
        anim.start(self)

    def _draw(self, *_):
        self.label.pos, self.label.size = self.pos, self.size
        self.label.text_size = self.size
        self.canvas.clear()
        r = min(self.width, self.height) / 2 - self.thick
        if r <= 0:
            return
        with self.canvas:
            Color(*TRACK)
            Line(circle=(self.center_x, self.center_y, r, 0, 360), width=self.thick)
            if self.value > 0.001:
                Color(*self.col)
                Line(circle=(self.center_x, self.center_y, r, 0, 360 * self.value), width=self.thick, cap="round")


class SecretField(BoxLayout):
    """Password input with a SHOW / HIDE toggle."""

    def __init__(self, hint, **kw):
        super().__init__(size_hint_y=None, height=dp(50), spacing=dp(8), **kw)
        self.field = Field(hint, password=True)
        self.toggle = GradientButton("SHOW", self._flip, kind="ghost", size_hint_x=None, width=dp(68))
        self.toggle.font_size = sp(11)
        self.add_widget(self.field)
        self.add_widget(self.toggle)

    def _flip(self):
        self.field.password = not self.field.password
        self.toggle.text = "SHOW" if self.field.password else "HIDE"

    @property
    def text(self):
        return self.field.text

    @text.setter
    def text(self, value):
        self.field.text = value


class QuickAction(ButtonBehavior, Card):
    """Small square shortcut on the home screen."""

    def __init__(self, label, icon, colors, **kw):
        super().__init__(radius=16, auto_height=False, height=dp(92), padding=(dp(4), dp(10)), spacing=dp(6), **kw)
        row = BoxLayout(size_hint_y=None, height=dp(38))
        row.add_widget(Widget())
        row.add_widget(Icon(icon, px=38, colors=colors))
        row.add_widget(Widget())
        self.add_widget(row)
        self.add_widget(Txt(label, size=11, bold=True, halign="center"))
        self.bind(state=lambda *_: setattr(self._fc, "rgba", SURFACE_HI if self.state == "down" else self.fill))


class StoreGate:
    """Master-password gate for an encrypted store file (notes, 2FA).

    Shows an unlock card; after unlocking it shows a slim "Unlocked / Lock" bar and a body area
    that the tool fills in its on_open() callback. All data lives in gate.state["data"].
    """

    def __init__(self, page, attr, noun, on_open, on_lock=None):
        self.attr, self.noun, self.on_open, self.on_lock = attr, noun, on_open, on_lock
        self.state = {"data": None, "salt": None, "master": None}
        self.master = SecretField("Master password")
        self.confirm = SecretField("Confirm (only when creating)")
        self.note = Txt("New data is encrypted with this password. It cannot be recovered if you forget it.",
                        size=12, color=MUTED)
        self.holder = GridLayout(cols=1, size_hint_y=None, spacing=dp(12))
        self.holder.bind(minimum_height=self.holder.setter("height"))
        self.body = GridLayout(cols=1, size_hint_y=None, spacing=dp(14))
        self.body.bind(minimum_height=self.body.setter("height"))
        self.gate = panel(self.master, self.confirm, GradientButton(f"Unlock {noun}", self.unlock), self.note)
        row = BoxLayout(size_hint_y=None, height=dp(40), spacing=dp(10))
        row.add_widget(Txt(paint("Unlocked", "green", True), size=14, pos_hint={"center_y": .5}))
        row.add_widget(GradientButton("Lock", self.lock, kind="ghost", size_hint_x=None, width=dp(90), height=dp(40)))
        self.bar = panel(row)
        self.holder.add_widget(self.gate)
        page.add_widget(self.holder)
        page.add_widget(self.body)

    @property
    def path(self):
        return getattr(core, self.attr)

    def say(self, text, color="grey"):
        self.note.text = paint(text, color)

    def unlock(self):
        pw = self.master.text
        if not pw:
            return
        try:
            import cryptography  # noqa: F401
        except ImportError:
            return self.say("This build has no 'cryptography' package, so encrypted storage is disabled.", "red")
        if not self.path.exists() and self.confirm.text != pw:
            return self.say("New store: type the same master password in both boxes.", "orange")
        try:
            data, salt = core.store_load(self.path, pw)
        except ValueError as e:
            return self.say(str(e), "red")
        self.state.update(data=data, salt=salt, master=pw)
        self.master.text = self.confirm.text = ""
        self.holder.clear_widgets()
        self.holder.add_widget(self.bar)
        self.on_open()

    def save(self):
        core.store_save(self.path, self.state["data"], self.state["master"], self.state["salt"])

    def lock(self):
        self.state.update(data=None, salt=None, master=None)
        self.body.clear_widgets()
        self.holder.clear_widgets()
        self.holder.add_widget(self.gate)
        self.say("Locked.", "grey")
        if self.on_lock:
            self.on_lock()


# ========================================================================= tools
# A builder receives the (scrollable) page and fills it with cards.
# build_links may expose page.api = {"scan": fn(text)} so the home screen can start a scan.

def build_links(page):
    url = Field("Paste a link (it is never opened)")
    out = ResultCard()

    def scan():
        raw = url.text.strip()
        if not raw:
            return
        out.message("Scanning...")

        def work():
            u, parsed, findings = core.analyze_url(raw)
            vt = note = None
            if parsed.scheme in ("http", "https") and parsed.hostname and core.VT_API_KEY:
                vt, note = core.vt_url_stats(u)
                if vt:
                    mal, sus = vt.get("malicious", 0), vt.get("suspicious", 0)
                    if mal >= 3:
                        findings.append((60, f"VirusTotal: {mal} engines flag this as malicious"))
                    elif mal + sus:
                        findings.append((30, f"VirusTotal: {mal} malicious, {sus} suspicious"))
            return u, parsed, findings, vt, note

        def done(res, err):
            if err:
                return out.message(f"Error: {err}", "red")
            u, parsed, findings, vt, note = res
            score = min(100, sum(p for p, _ in findings))
            label, _ = core.url_verdict(score)
            lines = [paint("Target", "grey"), paint(u, "cyan"),
                     paint("Host  ", "grey") + paint(parsed.hostname or "N/A", "white"), ""]
            if not findings:
                lines.append(bullet("green", "No suspicious indicators found."))
            for pts, txt in sorted(findings, key=lambda x: -x[0]):
                lines.append(bullet(points_color(pts), f"+{pts}  {txt}"))
            if vt:
                lines.append(paint(f"VirusTotal: malicious {vt.get('malicious', 0)}, suspicious "
                                   f"{vt.get('suspicious', 0)}, harmless {vt.get('harmless', 0)}", "grey"))
            elif note:
                lines.append(paint(note, "grey"))
            lines += ["", paint("Heuristic result, not a guarantee. When in doubt, do not open it.", "grey")]
            out.show(lines, meter=(score, label, "phishing risk"))

        run_bg(work, done)

    page.api = {"scan": lambda text: (setattr(url, "text", text), scan())}
    out.message("Paste a link above. Nothing is opened or visited.")
    page.add_widget(panel(url, GradientButton("Scan link", scan)))
    page.add_widget(out)


def build_email(page):
    box = Field("Paste the full email headers here", multiline=True, height=dp(150))
    out = ResultCard()

    def scan():
        raw = box.text
        if not raw.strip():
            return
        summary, findings = core.analyze_email_headers(raw[:200_000])
        score = min(100, sum(p for p, _ in findings))
        label, _ = core.email_verdict(score)
        lines = []
        for key, title in (("from", "From"), ("return_path", "Return-Path"), ("reply_to", "Reply-To"),
                           ("subject", "Subject")):
            lines.append(paint(f"{title}  ", "grey") + escape_markup(str(summary[key])))
        lines.append(paint("SPF / DKIM / DMARC  ", "grey") +
                     escape_markup(f"{summary['spf']} / {summary['dkim']} / {summary['dmarc']}"))
        lines.append("")
        if not findings:
            lines.append(bullet("green", "No suspicious indicators found."))
        for pts, txt in sorted(findings, key=lambda x: -x[0]):
            lines.append(bullet(points_color(pts), f"+{pts}  {txt}"))
        lines += ["", paint("Headers can be forged too. Passing SPF/DKIM/DMARC does not prove a mail is safe.", "grey")]
        out.show(lines, meter=(score, label, "spoofing risk"))

    out.message("Gmail: open the mail > three dots > Show original > copy the top part and paste it above.")
    page.add_widget(panel(box, GradientButton("Analyze headers", scan)))
    page.add_widget(out)


def build_leak(page):
    pw = Field("Password to check", password=True)
    out = ResultCard()

    def check():
        if not pw.text:
            return
        out.message("Checking...")
        secret = pw.text

        def done(n, e):
            if e:
                out.message(f"Could not check: {type(e).__name__} (is there internet?)", "red")
            elif n:
                out.show([bullet("red", f"Found in {n:,} known data breaches.", True),
                          paint("Do NOT use this password anywhere.", "grey")], meter=(100, "exposed", "breach exposure"))
            else:
                out.show([bullet("green", "Not found in known breaches.", True)], meter=(0, "not found", "breach exposure"))

        run_bg(lambda: core.pwned_count(secret), done)

    out.message("Only the first 5 characters of the password's SHA-1 hash are sent (k-anonymity). "
                "The password never leaves your phone.")
    page.add_widget(panel(pw, GradientButton("Check password", check)))
    page.add_widget(out)


def build_passwords(page):
    pw = Field("Type a password to rate it")
    length = Slider(min=8, max=40, value=20, step=1, size_hint_y=None, height=dp(36))
    len_label = Txt("Length: 20", size=13, color=MUTED)
    length.bind(value=lambda s, v: setattr(len_label, "text", f"Length: {int(v)}"))
    out = ResultCard()
    gen_out = Field("Generated password appears here")
    gen_out.readonly = True

    def rate(*_):
        bits, notes = core.password_entropy(pw.text)
        label, _ = core.strength_label(bits)
        score = int(min(100, bits / 1.2))
        out.show([paint(f"~{bits:.0f} bits of entropy", "grey")] + [bullet("yellow", n) for n in notes],
                 meter=(score, label, "strength", True))

    def generate():
        gen_out.text = core.generate_password(int(length.value))

    def copy():
        if gen_out.text:
            Clipboard.copy(gen_out.text)
            out.message("Copied to clipboard.", "green")

    pw.bind(text=rate)
    out.message("Type a password above to see how strong it is.")
    page.add_widget(panel(Txt("RATE A PASSWORD", size=11, color=MUTED, bold=True), pw))
    page.add_widget(out)
    page.add_widget(panel(Txt("GENERATE A STRONG ONE", size=11, color=MUTED, bold=True), len_label, length,
                          GradientButton("Generate", generate, kind="good"), gen_out,
                          GradientButton("Copy to clipboard", copy, kind="ghost")))

    words = Slider(min=3, max=8, value=5, step=1, size_hint_y=None, height=dp(36))
    words_label = Txt("Words: 5", size=13, color=MUTED)
    words.bind(value=lambda s_, v: setattr(words_label, "text", f"Words: {int(v)}"))
    phrase = Field("Passphrase appears here")
    phrase.readonly = True
    phrase_info = Txt("", size=12, color=MUTED)

    def make_phrase():
        n = int(words.value)
        phrase.text = core.generate_passphrase(n)
        phrase_info.text = f"About {core.passphrase_bits(n):.0f} bits of entropy. Easy to remember, hard to guess."

    def copy_phrase():
        if phrase.text:
            Clipboard.copy(phrase.text)
            phrase_info.text = paint("Copied to clipboard.", "green")

    page.add_widget(panel(Txt("PASSPHRASE (EASY TO REMEMBER)", size=11, color=MUTED, bold=True), words_label, words,
                          GradientButton("Generate passphrase", make_phrase, kind="good"), phrase, phrase_info,
                          GradientButton("Copy passphrase", copy_phrase, kind="ghost")))


def build_vault(page):
    master = Field("Master password", password=True)
    confirm = Field("Confirm (only when creating a new vault)", password=True)
    out = ResultCard()
    state = {"entries": None, "salt": None, "master": None}
    body = GridLayout(cols=1, spacing=dp(12), size_hint_y=None)
    body.bind(minimum_height=body.setter("height"))

    def unlock():
        if not master.text:
            return
        try:
            import cryptography  # noqa: F401
        except ImportError:
            return out.message("This build has no 'cryptography' package, so the vault is disabled.", "red")
        if not core.VAULT_FILE.exists() and confirm.text != master.text:
            return out.message("New vault: type the same master password in both boxes.", "orange")
        try:
            entries, salt = core.vault_load(master.text)
        except ValueError as e:
            return out.message(str(e), "red")
        confirm.text = ""
        state.update(entries=entries, salt=salt, master=master.text)
        master.text = ""
        render()

    def save():
        core.vault_save(state["entries"], state["master"], state["salt"])

    def render():
        body.clear_widgets()
        name, user, pwd = Field("Name (e.g. gmail)"), Field("Username / email"), Field("Password (empty = generate)")

        def add():
            if not name.text.strip():
                return
            state["entries"][name.text.strip()] = {
                "user": user.text, "password": pwd.text or core.generate_password(20),
                "added": time.strftime("%Y-%m-%d")}
            save()
            render()

        body.add_widget(panel(Txt("ADD AN ACCOUNT", size=11, color=MUTED, bold=True), name, user, pwd,
                              GradientButton("Add / update entry", add, kind="good")))
        listing = ResultCard()
        lines = [paint(n, "cyan", True) + paint(f"   {e.get('user', '')}", "grey")
                 for n, e in sorted(state["entries"].items())]
        listing.show(lines or [paint("Vault is empty.", "grey")])
        body.add_widget(listing)
        pick = Field("Entry name to copy / delete")

        def copy_pw():
            e = state["entries"].get(pick.text.strip())
            if e:
                Clipboard.copy(e["password"])
                listing.show([paint(f"Password of '{pick.text.strip()}' copied.", "green")])

        def delete():
            if state["entries"].pop(pick.text.strip(), None) is not None:
                save()
                render()

        row = BoxLayout(size_hint_y=None, height=dp(50), spacing=dp(10))
        row.add_widget(GradientButton("Copy password", copy_pw))
        row.add_widget(GradientButton("Delete", delete, kind="bad"))
        body.add_widget(panel(pick, row))

    out.message("New vault: the first master password you enter becomes the key. It cannot be recovered.")
    page.add_widget(panel(master, confirm, GradientButton("Unlock / create vault", unlock)))
    page.add_widget(body)
    page.add_widget(out)


def build_secrets(page):
    row = PathRow("File or folder to scan", folders=True)
    out = ResultCard()

    def scan():
        if not row.path:
            return
        out.message("Scanning...")
        root = Path(row.path).expanduser()

        def done(res, err):
            if err:
                return out.message(f"Error: {err}", "red")
            checked, results = res
            total = sum(len(h) for h in results.values())
            lines = []
            for path, hits in results.items():
                lines.append(paint(path, "cyan"))
                for number, label, masked in hits:
                    lines.append(paint(f"   line {number}  ", "grey") + escape_markup(f"{label}  {masked}"))
            lines += ["", bullet("red" if total else "green",
                                 f"{total} possible secret(s) in {len(results)} file(s), {checked} files checked.", True)]
            if total:
                lines.append(paint("Treat any real key found here as exposed: revoke it and keep it in an "
                                   "environment variable, never inside code.", "grey"))
            out.show(lines)

        run_bg(lambda: core.scan_secrets(root), done)

    out.message("Finds API keys, tokens, passwords and private keys left inside files. Values are shown masked.")
    page.add_widget(panel(row, GradientButton("Find secrets", scan)))
    page.add_widget(out)


def build_hash(page):
    row = PathRow("File to check")
    out = ResultCard()

    def check():
        path = Path(row.path).expanduser()
        if not path.is_file():
            return out.message("File not found.", "red")
        out.message("Hashing...")

        def work():
            digest = core.sha256_file(path)
            result = core.vt_request(f"files/{digest}") if core.VT_API_KEY and core.ensure_requests() else None
            return digest, result

        def done(res, err):
            if err:
                return out.message(f"Error: {type(err).__name__}", "red")
            digest, r = res
            lines = [paint("SHA-256", "grey"), paint(digest, "cyan"), ""]
            meter = None
            if r is None:
                lines.append(paint("Add a VirusTotal key in Settings to look this hash up.", "grey"))
            elif r.status_code == 404:
                lines.append(bullet("orange", "Unknown to VirusTotal. No verdict (the file was NOT uploaded)."))
            elif r.status_code == 200:
                st = r.json()["data"]["attributes"]["last_analysis_stats"]
                mal, sus = st.get("malicious", 0), st.get("suspicious", 0)
                lines.append(paint(f"malicious {mal}, suspicious {sus}, harmless {st.get('harmless', 0)}, "
                                   f"undetected {st.get('undetected', 0)}", "grey"))
                score = min(100, mal * 20 + sus * 8)
                label = "malicious" if mal >= 3 else "flagged" if mal + sus else "clean"
                meter = (score, label, "VirusTotal engines")
            else:
                lines.append(bullet("red", f"VirusTotal HTTP {r.status_code}"))
            out.show(lines, meter=meter)

        run_bg(work, done)

    out.message("The file never leaves your phone. Only its fingerprint (hash) is looked up.")
    page.add_widget(panel(row, GradientButton("Hash + VirusTotal lookup", check)))
    page.add_widget(out)


def build_disguised(page):
    row = PathRow("Folder to scan (e.g. Download)", folders=True)
    out = ResultCard()

    def scan():
        if not row.path:
            return
        out.message("Scanning...")
        root = Path(row.path).expanduser()

        def done(res, err):
            if err:
                return out.message(f"Error: {err}", "red")
            checked, hits = res
            lines = []
            for score, path, found in hits[:60]:
                name, _ = severity(score)
                lines.append(bullet(name, core.visible_name(str(path)), True))
                lines += [paint("     " + txt, "grey") for _, txt in found]
            lines += ["", bullet("red" if hits else "green", f"{checked} files checked, {len(hits)} suspicious.", True)]
            if hits:
                lines.append(paint("Do not open the flagged files. Check them with the Hash tool first.", "grey"))
            out.show(lines)

        run_bg(lambda: core.scan_disguised(root), done)

    out.message("Finds programs pretending to be photos or documents, double extensions, and hidden "
                "direction-override characters in names.")
    page.add_widget(panel(row, GradientButton("Scan folder", scan)))
    page.add_widget(out)


def build_locker(page):
    row = PathRow("File to lock / unlock")
    pw = Field("Password", password=True)
    out = ResultCard()

    def ready(need_file=True):
        try:
            import cryptography  # noqa: F401
        except ImportError:
            out.message("This build has no 'cryptography' package, so the locker is disabled.", "red")
            return None
        path = Path(row.path).expanduser()
        if not (path.is_file() and pw.text):
            out.message("Choose a file and type a password.", "orange")
            return None
        return path

    def lock():
        path = ready()
        if path is None:
            return
        try:
            res = core.lock_file(path, pw.text)
            out.show([bullet("green", "Locked: " + str(res), True),
                      paint("The original file was NOT deleted. Delete it yourself once you have tested unlocking.", "grey")])
        except Exception as e:
            out.message(str(e), "red")

    def unlock():
        path = ready()
        if path is None:
            return
        try:
            out.show([bullet("green", "Restored: " + str(core.unlock_file(path, pw.text)), True)])
        except Exception as e:
            out.message(str(e), "red")

    buttons = BoxLayout(size_hint_y=None, height=dp(50), spacing=dp(10))
    buttons.add_widget(GradientButton("Lock", lock, kind="good"))
    buttons.add_widget(GradientButton("Unlock", unlock))
    out.message("Encrypts a file into <name>.guba with your password (Fernet + PBKDF2). "
                "A forgotten password cannot be recovered.")
    page.add_widget(panel(row, pw, buttons))
    page.add_widget(out)


def build_metadata(page):
    row = PathRow("JPEG or PNG photo")
    out = ResultCard()

    def clean():
        path = Path(row.path).expanduser()
        if not path.is_file():
            return out.message("File not found.", "red")
        try:
            res, old, new = core.write_clean_copy(path)
            out.show([bullet("green", "Clean copy saved", True), escape_markup(str(res)),
                      paint(f"{old:,} -> {new:,} bytes. The original is untouched.", "grey")])
        except Exception as e:
            out.message(f"Cannot clean this file: {e}", "red")

    out.message("Removes camera info, time and GPS from a JPEG/PNG and saves <name>_clean next to it. "
                "Share the clean copy.")
    page.add_widget(panel(row, GradientButton("Create clean copy (no EXIF)", clean)))
    page.add_widget(out)


def build_photo(page):
    row = PathRow("Photo path")
    out = ResultCard()
    state = {}

    def inspect():
        path = Path(row.path).expanduser()
        if not path.is_file():
            return out.message("File not found.", "red")
        with open(path, "rb") as f:
            data = f.read(50 << 20)
        r = core.inspect_photo(data)
        if not r["found"]:
            if r["reason"] == "heic":
                return out.message("HEIC/HEIF photo. Convert it to JPEG first, then inspect the JPEG.", "orange")
            return out.message("No EXIF metadata found. WhatsApp, Telegram, Facebook, Instagram and X remove "
                               "it on upload, so photos saved from those apps usually have none.", "orange")
        lines = []

        def add(label, value, color="white"):
            if value not in (None, ""):
                lines.append(paint(f"{label}  ", "grey") + paint(value, color))

        for label, key, col in (("Camera", "camera", "cyan"), ("Lens", "lens", "white"), ("Taken", "taken", "yellow"),
                                ("Settings", "settings", "white"), ("Size", "size", "white"),
                                ("Software", "software", "white"), ("Artist", "artist", "white"),
                                ("Owner", "owner", "white"), ("Serial", "serial", "white"),
                                ("Copyright", "copyright", "white")):
            add(label, r[key], col)
        lines.append("")
        if r["coords"]:
            lat, lon = r["coords"]
            add("GPS", f"{lat:.6f}, {lon:.6f}", "red")
            add("Altitude", f"{r['altitude']:.0f} m" if r["altitude"] is not None else None)
            add("Direction", f"{r['direction']:.0f} deg" if r["direction"] is not None else None)
            add("GPS time", r["gps_time"])
            lines.append(paint("Coordinates are where the camera was, not necessarily the subject.", "grey"))
            state["maplink"] = f"https://www.google.com/maps?q={lat:.6f},{lon:.6f}"
        else:
            lines.append(bullet("green", "No GPS location stored in this photo."))
        for level, msg in r["risks"]:
            lines.append(bullet("red" if level == "HIGH" else "orange", msg))
        out.show(lines)

    def open_map():
        link = state.get("maplink")
        if link:
            import webbrowser
            webbrowser.open(link)

    out.message("Shows the hidden data inside a photo file: camera, time and GPS location.")
    page.add_widget(panel(row, GradientButton("Inspect photo", inspect),
                          GradientButton("Open GPS on map", open_map, kind="ghost")))
    page.add_widget(out)


class ThemeSwatch(ButtonBehavior, Card):
    """Tap to switch the color theme. Shows the theme's gradient."""

    def __init__(self, name, selected, **kw):
        t = THEMES[name]
        super().__init__(radius=14, auto_height=False, height=dp(76), padding=dp(10), spacing=dp(6),
                         border=ACCENT if selected else BORDER, **kw)
        strip = Widget(size_hint_y=None, height=dp(22))
        with strip.canvas:
            Color(1, 1, 1, 1)
            bar = RoundedRectangle(texture=gradient_texture([rgba(t["brand_a"]), rgba(t["brand_b"]), rgba(t["accent"])]),
                                   radius=[dp(8)])

        def sync(*_):
            bar.pos, bar.size = strip.pos, strip.size
        strip.bind(pos=sync, size=sync)
        self.add_widget(strip)
        self.add_widget(Txt(name, size=13, bold=selected, color=ACCENT if selected else TEXT))


def build_settings(page):
    vt = Field("VirusTotal API key", password=True)
    ai_key = Field("Gemini API key (free, for AI Analyst)", password=True)
    cur, new = Field("Current password", password=True), Field("New password (min 8)", password=True)
    out = ResultCard()
    saved = core.load_settings()
    vt.text = str(saved.get("vt_key", "") or "")
    ai_key.text = str(saved.get("ai_key", "") or "")

    def save_vt():
        s = core.load_settings()
        s["vt_key"] = vt.text.strip()
        core.save_settings(s)
        core.set_vt_key(vt.text)
        out.message("VirusTotal key saved on this device." if vt.text.strip() else "Key removed.", "green")

    def save_ai():
        s = core.load_settings()
        s["ai_key"] = ai_key.text.strip()
        core.save_settings(s)
        out.message("AI key saved on this device." if ai_key.text.strip() else "AI key removed.", "green")

    def change_pw():
        if not core.check_login(core.USERNAME, cur.text):
            return out.message("Current password is wrong.", "red")
        try:
            core.create_password(new.text)
        except ValueError as e:
            return out.message(str(e), "red")
        cur.text = new.text = ""
        out.message("Password changed.", "green")

    def all_files():
        if platform != "android":
            return out.message("Only needed on Android.", "grey")
        ok = request_all_files_access()
        out.message("Opened the Android settings page. Enable 'Allow access to all files' for GUBA, then come back."
                    if ok else "Could not open the settings page. Open Android Settings > Apps > GUBA > "
                    "Permissions > Files and media > Allow management of all files.", "orange")

    out.message("GUBA WhatsApp Guard for Android. No ads, no trackers. Link, hash and breach checks use the "
                "internet; everything else works offline.")
    lang_row = BoxLayout(size_hint_y=None, height=dp(50), spacing=dp(10))
    en_btn = GradientButton("English", lambda: APP.restyle(lang="en"), kind="primary" if not i18n.is_ar() else "ghost")
    ar_btn = GradientButton(i18n.visual_line(i18n.AR_NAME), lambda: APP.restyle(lang="ar"),
                            kind="primary" if i18n.is_ar() else "ghost",
                            **({"font_name": AR_FAMILY} if AR_READY["ok"] else {}))
    lang_row.add_widget(en_btn)
    lang_row.add_widget(ar_btn)
    page.add_widget(panel(Txt("LANGUAGE", size=11, color=MUTED, bold=True),
                          Txt("App language. The app restarts its screens to apply it.", size=12, color=MUTED), lang_row,
                          Txt("Tool results (findings) stay in English for now.", size=12, color=DIM)))
    swatches = GridLayout(cols=2, spacing=dp(10), size_hint_y=None)
    swatches.bind(minimum_height=swatches.setter("height"))
    for name in THEME_ORDER:
        sw = ThemeSwatch(name, name == THEME["name"])
        sw.bind(on_release=lambda _w, n=name: APP.restyle(theme=n))
        swatches.add_widget(sw)
    page.add_widget(panel(Txt("THEME", size=11, color=MUTED, bold=True),
                          Txt("Pick a color theme. It applies immediately.", size=12, color=MUTED), swatches))
    page.add_widget(panel(Txt("VIRUSTOTAL", size=11, color=MUTED, bold=True), vt,
                          GradientButton("Save key", save_vt)))
    page.add_widget(panel(Txt("AI KEY (GEMINI, FREE)", size=11, color=MUTED, bold=True), ai_key,
                          Txt("Get one free at aistudio.google.com. Used only by AI Analyst.", size=12, color=MUTED),
                          GradientButton("Save AI key", save_ai)))
    page.add_widget(panel(Txt("APP PASSWORD", size=11, color=MUTED, bold=True), cur, new,
                          GradientButton("Change password", change_pw)))
    page.add_widget(panel(Txt("FILE ACCESS", size=11, color=MUTED, bold=True),
                          Txt("Needed to scan the Downloads folder.", size=13, color=MUTED),
                          GradientButton("Allow access to all files", all_files, kind="ghost")))
    page.add_widget(out)


def build_scam(page):
    box = Field("Paste the message here (SMS, WhatsApp, email)", multiline=True, height=dp(150))
    out = ResultCard()

    def paste():
        try:
            box.text = Clipboard.paste() or ""
        except Exception:
            out.message("Could not read the clipboard. Long-press the box and paste.", "orange")

    def analyze():
        text = box.text.strip()
        if not text:
            return
        score, findings, urls = core.analyze_message(text[:20_000])
        label, _ = core.scam_verdict(score)
        lines = []
        if not findings:
            lines.append(bullet("green", "No common scam patterns found."))
        for pts, txt in findings:
            lines.append(bullet(points_color(pts), f"+{pts}  {txt}"))
        if urls:
            lines += ["", paint("Links found (not opened):", "grey")] + [paint(u[:70], "cyan") for u in urls[:5]]
        lines.append("")
        if score >= 35:
            lines += [bullet("red", "Do not click links or call numbers in it.", True),
                      bullet("red", "Never send codes, PINs or passwords.", True),
                      bullet("orange", "Contact the real company through its official app or number."),
                      bullet("orange", "Block the sender and report the message.")]
        else:
            lines.append(paint("Low score does not prove it is safe. If it asks for money or codes, verify first.", "grey"))
        out.show(lines, meter=(score, label, "scam likelihood"))

    out.message("Works on English and Arabic messages. Nothing leaves your phone.")
    page.add_widget(panel(box, GradientButton("Analyze message", analyze),
                          GradientButton("Paste from clipboard", paste, kind="ghost")))
    page.add_widget(out)


class CodeRow(Card):
    """One live 2FA account: code, countdown bar, copy and (two-tap) remove."""

    def __init__(self, name, secret, digits, period, on_remove, **kw):
        super().__init__(radius=16, padding=dp(14), spacing=dp(8), **kw)
        self.secret, self.digits, self.period, self.armed = secret, digits, period, False
        self.on_remove, self.name = on_remove, name
        top = BoxLayout(size_hint_y=None, height=dp(24), spacing=dp(8))
        top.add_widget(Txt(name[:34], size=13, color=MUTED, bold=True, pos_hint={"center_y": .5}))
        self.remove_btn = GradientButton("Remove", self._remove, kind="ghost", size_hint_x=None, width=dp(84), height=dp(30))
        self.remove_btn.font_size = sp(11)
        top.add_widget(self.remove_btn)
        self.add_widget(top)
        self.code = Txt("", size=36, bold=True)
        self.add_widget(self.code)
        self.bar = Bar(height=dp(6))
        self.add_widget(self.bar)
        bottom = BoxLayout(size_hint_y=None, height=dp(38), spacing=dp(10))
        self.secs = Txt("", size=12, color=MUTED, pos_hint={"center_y": .5})
        bottom.add_widget(self.secs)
        bottom.add_widget(GradientButton("Copy code", self._copy, size_hint_x=None, width=dp(120), height=dp(38)))
        self.add_widget(bottom)
        self.update()

    def current(self):
        return core.totp_code(self.secret, digits=self.digits, period=self.period)

    def update(self):
        left = core.totp_remaining(period=self.period)
        code = self.current()
        half = len(code) // 2
        shown = f"{code[:half]} {code[half:]}"
        color = "red" if left <= 5 else "orange" if left <= 10 else "cyan"
        self.code.text = paint(shown, color, True)
        self.bar.set(left / self.period, {"red": BAD_C, "orange": ORANGE_C}.get(color, ACCENT))
        self.secs.text = f"refreshes in {int(left) + 1}s"

    def _copy(self):
        Clipboard.copy(self.current())
        self.secs.text = paint("copied", "green")

    def _remove(self):
        if not self.armed:
            self.armed = True
            self.remove_btn.text = "Sure?"
            Clock.schedule_once(self._disarm, 3)
            return
        self.on_remove(self.name)

    def _disarm(self, *_):
        self.armed = False
        self.remove_btn.text = "Remove"


def build_totp(page):
    rows: list = []
    ticker = {"ev": None}

    def tick(*_):
        for r in rows:
            r.update()

    def start():
        if ticker["ev"] is None:
            ticker["ev"] = Clock.schedule_interval(tick, .5)

    def stop():
        if ticker["ev"] is not None:
            ticker["ev"].cancel()
            ticker["ev"] = None

    def on_lock():
        rows.clear()
        stop()

    page.add_widget(Txt("Codes match Google Authenticator. Secrets are stored encrypted on this phone.",
                        size=12, color=DIM))
    gate = StoreGate(page, "TOTP_FILE", "2FA codes", lambda: (render(), start()), on_lock)
    page.on_leave = stop
    page.on_enter = lambda: start() if rows else None

    def render():
        gate.body.clear_widgets()
        rows.clear()
        accounts = gate.state["data"].setdefault("accounts", {})
        name, secret = Field("Account name (e.g. GitHub)"), Field("Secret key or otpauth:// link")
        status = Txt("", size=13, color=MUTED)

        def add():
            try:
                label, sec, digits, period = core.parse_otpauth(secret.text)
            except ValueError as e:
                status.text = paint(str(e), "red")
                return
            title = name.text.strip() or label or "Account"
            accounts[title] = {"secret": sec, "digits": digits, "period": period}
            gate.save()
            render()

        def remove(title):
            accounts.pop(title, None)
            gate.save()
            render()

        for title in sorted(accounts, key=str.lower):
            a = accounts[title]
            row = CodeRow(title, a["secret"], a.get("digits", 6), a.get("period", 30), remove)
            rows.append(row)
            gate.body.add_widget(row)
        if not accounts:
            gate.body.add_widget(panel(Txt("No accounts yet. Add one below.", size=14, color=MUTED)))
        gate.body.add_widget(panel(
            Txt("ADD AN ACCOUNT", size=11, color=MUTED, bold=True), name, secret,
            Txt("In the service's 2FA setup choose 'enter key manually' and paste the key here.", size=12, color=MUTED),
            GradientButton("Add account", add, kind="good"), status))


def build_notes(page):
    gate = StoreGate(page, "NOTES_FILE", "notes", lambda: render())

    def render():
        gate.body.clear_widgets()
        notes = gate.state["data"].setdefault("notes", {})
        title = Field("Title")
        text = Field("Write your note here", multiline=True, height=dp(180))
        status = Txt("", size=13, color=MUTED)

        def save_note():
            t = title.text.strip()
            if not t:
                status.text = paint("Give the note a title first.", "orange")
                return
            notes[t] = {"text": text.text, "updated": time.strftime("%Y-%m-%d %H:%M")}
            gate.save()
            render()

        def delete_note():
            if notes.pop(title.text.strip(), None) is not None:
                gate.save()
                render()

        row = BoxLayout(size_hint_y=None, height=dp(50), spacing=dp(10))
        row.add_widget(GradientButton("Save note", save_note, kind="good"))
        row.add_widget(GradientButton("Delete", delete_note, kind="bad"))
        gate.body.add_widget(panel(Txt("NEW OR EDIT", size=11, color=MUTED, bold=True), title, text, row, status))

        listing = Card()
        listing.add_widget(Txt("YOUR NOTES - tap one to open", size=11, color=MUTED, bold=True))

        def load(t):
            title.text, text.text = t, notes[t]["text"]
            status.text = paint(f"Opened. Last saved {notes[t].get('updated', '')}", "grey")

        for t in sorted(notes, key=str.lower):
            listing.add_widget(GradientButton(t[:40], lambda t=t: load(t), kind="ghost", height=dp(44)))
        if not notes:
            listing.add_widget(Txt("No notes yet.", size=14, color=MUTED))
        gate.body.add_widget(listing)


def build_decoder(page):
    box = Field("Paste text, a token or an encoded string", multiline=True, height=dp(130))
    out = ResultCard()
    last = {"text": ""}

    def show(title, text, meter=None, extra=()):
        last["text"] = text
        out.show([paint(title, "grey"), escape_markup(text[:6000])] + list(extra), meter=meter)

    def need():
        t = box.text
        if not t.strip():
            out.message("Paste something above first.", "orange")
            return None
        return t

    def op_encode(label, fn):
        def run():
            t = need()
            if t is not None:
                show(label, fn(t))
        return run

    def op_decode(label, fn):
        def run():
            t = need()
            if t is None:
                return
            try:
                res = fn(t.strip())
            except Exception:
                res = None
            if res is None:
                out.message(f"This does not look like valid {label} text.", "orange")
            else:
                show(label, res)
        return run

    def jwt():
        t = need()
        if t is None:
            return
        try:
            header, payload, notes = core.decode_jwt(t)
        except ValueError as e:
            return out.message(str(e), "orange")
        lines = [paint("Header", "grey"), escape_markup(json.dumps(header, indent=1)), "",
                 paint("Payload", "grey"), escape_markup(json.dumps(payload, indent=1)[:3000]), ""]
        for pts, txt in notes:
            lines.append(bullet(points_color(pts), txt))
        lines.append(paint("Decoded only. The signature is NOT verified.", "grey"))
        last["text"] = json.dumps(payload, indent=1)
        out.show(lines, meter=(min(100, sum(p for p, _ in notes)), "token risk" if notes else "clean", "token risk"))

    def hashes():
        t = need()
        if t is None:
            return
        h = core.hash_text(t)
        last["text"] = h["sha256"]
        out.show([paint(k.upper(), "grey") + "\n" + paint(v, "cyan") for k, v in h.items()])

    def auto():
        t = need()
        if t is None:
            return
        s, found = t.strip(), []
        if s.count(".") == 2 and s.startswith("eyJ"):
            found.append(bullet("yellow", "Looks like a JWT. Use the JWT button.", True))
        cur, layers = s, 0
        while layers < 5:
            dec = core.try_base64(cur)
            if dec is None or dec == cur:
                break
            cur, layers = dec, layers + 1
        if layers:
            found.append(bullet("cyan", f"Base64 decoded ({layers} layer{'s' if layers > 1 else ''}):", True))
            found.append(escape_markup(cur[:1500]))
            last["text"] = cur
        hx = core.try_hex(s)
        if hx:
            found.append(bullet("cyan", "Hex decoded:", True))
            found.append(escape_markup(hx[:1500]))
        if "%" in s and unquote(s) != s:
            found.append(bullet("cyan", "URL decoded:", True))
            found.append(escape_markup(unquote(s)[:1500]))
        kinds = {32: "MD5", 40: "SHA-1", 64: "SHA-256", 128: "SHA-512"}
        if re.fullmatch(r"[0-9a-fA-F]+", s) and len(s) in kinds:
            found.append(bullet("yellow", f"Same length as a {kinds[len(s)]} hash. Hashes cannot be decoded.", True))
        if re.search(r"https?://", cur, re.I) and cur != s:
            found.append(bullet("orange", "A hidden link was inside. Scan it before opening.", True))
        out.show(found or [bullet("grey", "Nothing recognized. It may be plain text or encrypted.")])

    ops = [("Auto", auto), ("B64 enc", op_encode("Base64", lambda t: base64.b64encode(t.encode()).decode())),
           ("B64 dec", op_decode("Base64", core.try_base64)),
           ("URL enc", op_encode("URL-encoded", lambda t: quote(t, safe=""))),
           ("URL dec", op_decode("URL", lambda t: unquote(t))),
           ("Hex enc", op_encode("Hex", lambda t: t.encode().hex())),
           ("ROT13", op_encode("ROT13", core.rot13)), ("JWT", jwt), ("Hashes", hashes)]
    grid = GridLayout(cols=3, spacing=dp(8), size_hint_y=None)
    grid.bind(minimum_height=grid.setter("height"))
    for label, fn in ops:
        b = GradientButton(label, fn, kind="primary" if label == "Auto" else "ghost", height=dp(44))
        b.font_size = sp(13)
        grid.add_widget(b)

    def copy():
        if last["text"]:
            Clipboard.copy(last["text"])

    out.message("Useful for checking what a suspicious string really contains.")
    page.add_widget(panel(box, grid, GradientButton("Copy last result", copy, kind="ghost")))
    page.add_widget(out)


def build_site(page):
    host = Field("Domain or URL (e.g. example.com)")
    out = ResultCard()

    def inspect():
        raw = host.text.strip()
        if not raw:
            return
        out.message("Inspecting... this can take a few seconds.")

        def done(res, err):
            if err:
                msg = str(err) if isinstance(err, ValueError) else f"Failed: {type(err).__name__} (is there internet?)"
                return out.message(msg, "red")
            lines = [paint("Host  ", "grey") + paint(res["host"], "cyan"),
                     paint("IPs   ", "grey") + escape_markup(", ".join(res["ips"][:3]))]
            tls = res["tls"]
            if tls:
                lines.append(paint("TLS   ", "grey") + escape_markup(f"{tls['version']}  {tls['cipher']}"))
                lines.append(paint("Cert  ", "grey") + escape_markup(
                    f"{tls['issuer']}, {tls['days_left']} days left"))
            lines.append("")
            for color, text in res["notes"]:
                lines.append(bullet(color, text))
            if not res["notes"]:
                lines.append(bullet("green", "Certificate and security headers look good."))
            lines += ["", paint("Checks the connection and headers only. It is not a malware scan.", "grey")]
            grade = core.grade_letter(res["score"])
            out.show(lines, meter=(res["score"], f"Grade {grade}", "site hardening", True))

        run_bg(lambda: core.inspect_site(raw), done)

    out.message("Checks the HTTPS certificate and the security headers a website sends.")
    page.add_widget(panel(host, GradientButton("Inspect site", inspect)))
    page.add_widget(out)


def build_lan(page):
    mine = core.local_ip()
    target = Field("Device IP on your network")
    target.text = core.guess_gateway()
    out = ResultCard()

    def scan(host):
        host = host.strip()
        if not host:
            return
        out.message(f"Checking {len(core.PORT_INFO)} common ports on {host}...")

        def done(ports, err):
            if err:
                msg = str(err) if isinstance(err, ValueError) else f"Failed: {type(err).__name__}"
                return out.message(msg, "orange")
            lines, risk = [], 0
            for p in ports:
                name, pts, why = core.PORT_INFO[p]
                risk += pts
                lines.append(bullet(points_color(pts) if pts >= 15 else "green" if pts == 0 else "yellow",
                                    f"{p}  {name}", True) + paint(f"  {why}", "grey"))
            if not ports:
                lines.append(bullet("green", "No common ports are open."))
            lines += ["", paint("Only scan devices you own. Closed ports are good news.", "grey")]
            score = min(100, risk)
            out.show(lines, meter=(score, "exposed" if score >= 30 else "low exposure" if score < 10 else "check it",
                                   f"{len(ports)} open port{'s' if len(ports) != 1 else ''}"))

        run_bg(lambda: core.scan_ports(host), done)

    out.message("Finds open doors on your router, camera or PC. Private addresses only (192.168.x.x, 10.x.x.x).")
    row = BoxLayout(size_hint_y=None, height=dp(50), spacing=dp(10))
    row.add_widget(GradientButton("Scan device", lambda: scan(target.text)))
    row.add_widget(GradientButton("This phone", lambda: scan("127.0.0.1"), kind="ghost"))
    page.add_widget(panel(Txt(paint("Your phone: ", "grey") + paint(mine, "cyan", True), size=14),
                          Txt("The router is usually the address ending in .1", size=12, color=MUTED), target, row))
    page.add_widget(out)


def build_audit(page):
    row = PathRow("Folder to audit", folders=True)
    for p in ("/storage/emulated/0/Download", "/storage/emulated/0/Downloads", str(Path.home() / "Downloads")):
        if os.path.isdir(p):
            row.field.text = p
            break
    out = ResultCard()

    def run():
        folder = row.path or "."
        out.message("Starting the audit...")

        def progress(msg):
            Clock.schedule_once(lambda dt: out.message(msg), 0)

        def done(res, err):
            if err:
                return out.message(f"Audit failed: {err}", "red")
            lines = [bullet(color, text) for color, text in res["lines"]]
            lines += ["", paint("Heuristic audit of the chosen folder, this phone's open ports and your setup. "
                                "It is not an antivirus scan.", "grey")]
            grade = core.grade_letter(res["score"])
            out.show(lines, meter=(res["score"], f"Grade {grade}", "overall safety", True))

        run_bg(lambda: core.guardian_audit(folder, progress), done)

    out.message("One tap runs the disguised-file scan, the secrets scan, a local port check and your setup checklist.")
    page.add_widget(panel(row, GradientButton("Run full audit", run)))
    page.add_widget(out)


def build_ai(page):
    box = Field("Paste anything suspicious: message, link, email, log or code", multiline=True, height=dp(160))
    out = ResultCard()

    def paste():
        try:
            box.text = Clipboard.paste() or ""
        except Exception:
            pass

    def ask():
        text = box.text.strip()
        if not text:
            return
        key = core.load_settings().get("ai_key", "")
        if not key:
            return out.message("Add your free Gemini key in Settings > AI key first.", "orange")
        out.message("Thinking...")

        def done(res, err):
            if err:
                return out.message(str(err) if isinstance(err, ValueError) else f"Failed: {type(err).__name__}", "red")
            out.show([escape_markup(res), "", paint("AI can be wrong. Treat it as a second opinion.", "grey")])

        run_bg(lambda: core.ai_ask(text, key), done)

    out.message("An AI security analyst. What you paste is sent to Google Gemini, so do not paste passwords.")
    page.add_widget(panel(box, GradientButton("Ask the analyst", ask),
                          GradientButton("Paste from clipboard", paste, kind="ghost")))
    page.add_widget(out)


def build_unmask(page):
    url = Field("Short or suspicious link (it is never opened in a browser)")
    out = ResultCard()

    def go():
        raw = url.text.strip()
        if not raw:
            return
        out.message("Following redirects safely...")

        def done(res, err):
            if err:
                return out.message(str(err) if isinstance(err, ValueError) else f"Failed: {type(err).__name__}", "red")
            lines = []
            if res["shortener"]:
                lines.append(bullet("yellow", "This is a link shortener. The real target is below.", True))
            for n, (code, u) in enumerate(res["chain"]):
                tag = "FINAL" if n == len(res["chain"]) - 1 else f"hop {n}"
                lines.append(paint(f"{tag}  ", "grey") + paint(f"[{code or '-'}]  ", "grey") +
                             paint(u[:90], "cyan" if tag == "FINAL" else "white", tag == "FINAL"))
            lines.append("")
            if not res["findings"]:
                lines.append(bullet("green", "No suspicious signs on the way or at the end."))
            for pts, txt in res["findings"]:
                lines.append(bullet(points_color(pts), f"+{pts}  {txt}"))
            lines += ["", paint("The page itself was never downloaded. Only the redirect headers were read.", "grey")]
            score = min(100, sum(p for p, _ in res["findings"]))
            label, _ = core.url_verdict(score)
            out.show(lines, meter=(score, label, "final destination risk"))

        run_bg(lambda: core.unmask_url(raw), done)

    out.message("Paste a bit.ly or any short link to see where it really goes, hop by hop.")
    page.add_widget(panel(url, GradientButton("Unmask link", go)))
    page.add_widget(out)


def build_lookalike(page):
    dom = Field("Domain or link (e.g. paypa1-login.com)")
    out = ResultCard()

    def check():
        raw = dom.text.strip()
        if not raw:
            return
        try:
            score, findings, info = core.lookalike_check(raw)
        except ValueError as e:
            return out.message(str(e), "orange")
        lines = [paint("Domain     ", "grey") + paint(info["host"], "cyan"),
                 paint("Registered  ", "grey") + paint(info["registered"], "white")]
        if info["unicode"] != info["host"]:
            lines.append(paint("Really reads  ", "grey") + escape_markup(info["unicode"]))
        lines.append("")
        if info["official"]:
            lines.append(bullet("green", f"This is an official {info['brand']} domain.", True))
        elif not findings:
            lines.append(bullet("green", "No imitation of a known brand detected."))
        for pts, txt in findings:
            lines.append(bullet(points_color(pts), f"+{pts}  {txt}"))
        lines += ["", paint("Knows about 40 popular brands, including Egyptian banks and telecoms. "
                            "Unknown brands are not covered.", "grey")]
        label = "OFFICIAL" if info["official"] else "FAKE-LOOKING" if score >= 50 else "SUSPICIOUS" if score >= 25 else \
            "LOOKS OK"
        out.show(lines, meter=(score, label, "imitation risk"))

    out.message("Catches typo domains, look-alike letters (Cyrillic a, 0 for o, rn for m) and punycode tricks.")
    page.add_widget(panel(dom, GradientButton("Check domain", check)))
    page.add_widget(out)


def build_hidden(page):
    box = Field("Paste text to inspect (message, command, code, link)", multiline=True, height=dp(140))
    out = ResultCard()
    state = {"clean": ""}

    def paste():
        try:
            box.text = Clipboard.paste() or ""
        except Exception:
            pass

    def scan():
        text = box.text
        if not text:
            return
        score, findings, revealed, cleaned = core.scan_hidden_text(text[:50_000])
        state["clean"] = cleaned
        lines = []
        if not findings:
            lines.append(bullet("green", "Only normal visible characters. Nothing hidden."))
        for pts, txt in findings:
            lines.append(bullet(points_color(pts), f"+{pts}  {txt}"))
        if findings:
            lines += ["", paint("What is really inside:", "grey"), escape_markup(revealed[:1500]), "",
                      paint("Cleaned version (hidden characters removed, look-alikes converted):", "grey"),
                      escape_markup(cleaned[:1500])]
        out.show(lines, meter=(score, "HIDDEN TRICKS" if score >= 40 else "SUSPICIOUS" if score else "CLEAN",
                               "hidden content"))

    def copy_clean():
        if state["clean"]:
            Clipboard.copy(state["clean"])
            out.message("Cleaned text copied.", "green")

    out.message("Attackers hide invisible characters and reversed text inside commands and links. This reveals them.")
    page.add_widget(panel(box, GradientButton("Reveal hidden characters", scan),
                          GradientButton("Paste", paste, kind="ghost"),
                          GradientButton("Copy cleaned text", copy_clean, kind="ghost")))
    page.add_widget(out)


def build_checksum(page):
    row = PathRow("File to verify")
    expected = Field("Hash published by the developer (MD5, SHA-1, SHA-256, SHA-512)")
    out = ResultCard()

    def verify():
        if not row.path or not expected.text.strip():
            return out.message("Choose a file and paste the expected hash.", "orange")
        out.message("Hashing the file...")

        def done(res, err):
            if err:
                return out.message(str(err) if isinstance(err, ValueError) else f"Error: {err}", "red")
            ok, alg, actual = res
            if ok:
                out.show([bullet("green", f"The {alg.upper()} hash matches. The file is exactly what was published.", True),
                          paint(actual, "grey")], meter=(0, "MATCH", "tampering risk"))
            else:
                out.show([bullet("red", f"The {alg.upper()} hash does NOT match.", True),
                          paint("Expected  ", "grey") + paint(expected.text.strip().split()[0].lower(), "white"),
                          paint("Actual    ", "grey") + paint(actual, "red"),
                          "", bullet("red", "Do not install or open this file. Download it again from the official site.", True)],
                         meter=(100, "MISMATCH", "tampering risk"))

        run_bg(lambda: core.verify_checksum(row.path, expected.text), done)

    out.message("Downloaded an APK or tool? Compare it with the hash on the official page to prove it was not changed.")
    page.add_widget(panel(row, expected, GradientButton("Verify file", verify)))
    page.add_widget(out)


def build_dns(page):
    out = ResultCard()

    def run():
        out.message("Comparing your network's DNS with encrypted DNS...")

        def done(res, err):
            if err:
                return out.message(str(err) if isinstance(err, ValueError) else f"Failed: {type(err).__name__}", "red")
            score, rows = res
            lines = []
            for r in rows:
                color = {"ok": "green", "warn": "yellow", "bad": "red"}[r["status"]]
                lines.append(bullet(color, r["domain"], True) + paint("  " + (r["note"] or "matches trusted DNS"), "grey"))
            lines.append("")
            lines.append(paint("A private or wrong address for a public site means the network may be redirecting you "
                               "(rogue Wi-Fi or router). Leave that network and avoid logging in.", "grey"))
            label = "HIJACK LIKELY" if score >= 40 else "CHECK" if score >= 10 else "DNS LOOKS HONEST"
            out.show(lines, meter=(score, label, "DNS tampering"))

        run_bg(core.dns_check, done)

    out.message("Detects Wi-Fi or routers that secretly redirect websites. Run it on public Wi-Fi.")
    page.add_widget(panel(GradientButton("Check my DNS", run)))
    page.add_widget(out)


def build_apps(page):
    out = ResultCard()

    def run():
        out.message("Reading installed apps...")

        def done(res, err):
            if err:
                return out.message(str(err) if isinstance(err, ValueError) else f"Failed: {type(err).__name__}", "orange")
            overall, ranked = res
            lines = []
            for a in ranked[:12]:
                if a["score"] < 20:
                    break
                name, _ = severity(a["score"])
                lines.append(bullet(name, f"{a['name'][:28]}  ({a['score']})", True))
                lines += [paint("     " + r, "grey") for r in a["reasons"][:3]]
            if not lines:
                lines.append(bullet("green", "No app stands out. Good."))
            lines += ["", paint(f"{len(ranked)} user apps checked. Permissions show what an app COULD do, not what it does. "
                                "Remove apps you do not use or trust.", "grey")]
            out.show(lines, meter=(overall, "RISKY APPS" if overall >= 50 else "REVIEW" if overall >= 25 else "LOOKS FINE",
                                   "riskiest apps"))

        def work():
            return core.audit_apps(core.list_installed_apps())

        run_bg(work, done)

    out.message("Ranks your installed apps by dangerous permissions: SMS, accessibility, overlay, unknown source.")
    page.add_widget(panel(GradientButton("Audit installed apps", run)))
    page.add_widget(out)


# name, short description, long description, icon, category, builder, id
class ToggleRow(ButtonBehavior, Card):
    """A tappable checklist row with a YES / NO pill."""

    def __init__(self, text, on_change, checked=False, **kw):
        super().__init__(radius=12, auto_height=False, height=dp(76), padding=dp(10), spacing=dp(6), **kw)
        self.checked, self.on_change = bool(checked), on_change
        row = BoxLayout(spacing=dp(10))
        row.add_widget(Txt(text, size=13))
        self.chip = Chip(pos_hint={"center_y": .5})
        row.add_widget(self.chip)
        self.add_widget(row)
        self._paint()
        self.bind(on_release=self._flip)

    def _paint(self):
        self.chip.set("YES" if self.checked else "NO", GOOD_C if self.checked else DIM)

    def _flip(self, *_):
        self.checked = not self.checked
        self._paint()
        self.on_change()


def toggle_list(page, items, chosen, changed):
    rows = []
    for i, (_pts, text) in enumerate(items):
        def on_change(i=i):
            changed()
        rows.append(ToggleRow(text, on_change, checked=i in chosen))
        page.add_widget(rows[-1])
    return rows


def build_phone(page):
    num = Field("Phone number (e.g. 01012345678 or +44...)")
    out = ResultCard()

    def check():
        try:
            score, findings, info = core.analyze_phone(num.text)
        except ValueError as e:
            return out.message(str(e), "orange")
        lines = [paint("Number     ", "grey") + paint(info["normalized"] or "-", "cyan", True)]
        if info["country"]:
            lines.append(paint("Country    ", "grey") + paint(info["country"], "white"))
        if info["carrier"]:
            lines.append(paint("Network    ", "grey") + paint(info["carrier"], "white"))
        if info["kind"]:
            lines.append(paint("Type       ", "grey") + paint(info["kind"], "white"))
        lines.append("")
        if not findings:
            lines.append(bullet("green", "No red flags in the number itself."))
        for pts, txt in findings:
            lines.append(bullet(points_color(pts), f"+{pts}  {txt}"))
        lines += ["", bullet("orange", "A bank, courier or company will never ask for a code or PIN by phone."),
                  bullet("orange", "Hang up and call the official number from their app or website."),
                  "", paint("This checks only the shape of the number. GUBA never looks up who owns a number.", "grey")]
        label = "SUSPICIOUS" if score >= 40 else "CAUTION" if score >= 15 else "NO RED FLAGS"
        out.show(lines, meter=(score, label, "risk signals"))

    out.message("Unknown caller or SMS sender? Check the number for premium ranges, callback traps and fake patterns.")
    page.add_widget(panel(num, GradientButton("Check number", check)))
    page.add_widget(out)


def build_headers(page):
    box = Field("Paste the raw email headers here", multiline=True, height=dp(160))
    out = ResultCard()

    def paste():
        try:
            box.text = Clipboard.paste() or ""
        except Exception:
            out.message("Could not read the clipboard. Long-press the box and paste.", "orange")

    def analyze():
        try:
            score, findings, info = core.analyze_headers(box.text)
        except ValueError as e:
            return out.message(str(e), "orange")
        lines = [paint("From       ", "grey") + paint(escape_markup(info["from"] or "-"), "cyan", True)]
        if info["name"]:
            lines.append(paint("Shown as   ", "grey") + escape_markup(info["name"][:60]))
        if info["reply"]:
            lines.append(paint("Reply-To   ", "grey") + escape_markup(info["reply"]))
        lines += [paint("Mail hops  ", "grey") + str(info["hops"]), ""]
        if not findings:
            lines.append(bullet("green", "The headers look consistent."))
        for pts, txt in findings:
            lines.append(bullet(points_color(pts), f"+{pts}  {escape_markup(txt)}"))
        lines += ["", paint("In Gmail: three dots, then Show original. Paste everything from the top.", "grey")]
        label = "FORGED LIKELY" if score >= 50 else "SUSPICIOUS" if score >= 25 else "LOOKS CONSISTENT"
        out.show(lines, meter=(score, label, "spoofing risk"))

    out.message("Catches spoofed senders: failed SPF, DKIM and DMARC, hidden reply addresses and fake display names.")
    page.add_widget(panel(box, GradientButton("Analyze headers", analyze),
                          GradientButton("Paste from clipboard", paste, kind="ghost")))
    page.add_widget(out)


def build_profile_flags(page):
    out = ResultCard()
    rows = toggle_list(page, core.PROFILE_FLAGS, set(), lambda: None)

    def evaluate():
        chosen = {i for i, r in enumerate(rows) if r.checked}
        score = core.checklist_score(core.PROFILE_FLAGS, chosen)
        lines = [bullet(points_color(core.PROFILE_FLAGS[i][0]), core.PROFILE_FLAGS[i][1]) for i in sorted(chosen)]
        if not lines:
            lines.append(bullet("green", "No red flags ticked."))
        lines.append("")
        if score >= 40:
            lines += [bullet("red", "This matches a scam or fake profile. Stop talking and do not send anything.", True),
                      bullet("orange", "Block and report the profile. Keep screenshots as proof.")]
        else:
            lines.append(paint("Still verify anyone who asks for money. Do a reverse image search of their photo "
                               "yourself with Google Lens or TinEye.", "grey"))
        out.show(lines, meter=(score, "HIGH RISK" if score >= 40 else "CAUTION" if score >= 15 else "LOW RISK",
                               "fake profile risk"))

    out.message("Someone contacted you? Tick what applies. GUBA scores the profile without searching for the person.")
    page.add_widget(panel(GradientButton("Evaluate profile", evaluate)))
    page.add_widget(out)


def build_privacy(page):
    out = ResultCard()
    saved = {int(i) for i in core.load_settings().get("privacy_done", []) if str(i).isdigit()}
    total = sum(p for p, _ in core.PRIVACY_ITEMS)
    rows = toggle_list(page, core.PRIVACY_ITEMS, saved, lambda: update())

    def update():
        chosen = {i for i, r in enumerate(rows) if r.checked}
        s = core.load_settings()
        s["privacy_done"] = sorted(chosen)
        core.save_settings(s)
        done = sum(core.PRIVACY_ITEMS[i][0] for i in chosen)
        risk = 100 - round(100 * done / total)
        lines = [bullet("orange", core.PRIVACY_ITEMS[i][1]) for i in range(len(rows)) if i not in chosen][:6]
        if not lines:
            lines.append(bullet("green", "Every privacy step is done.", True))
        else:
            lines.insert(0, paint("Do these next:", "grey"))
        out.show(lines, meter=(risk, "EXPOSED" if risk >= 60 else "FAIR" if risk >= 30 else "WELL PROTECTED",
                               "exposure"))

    out.message("Tap YES for each setting you already use. Your answers stay on this phone.")
    page.add_widget(out)
    update()


def build_impersonation(page):
    out = ResultCard()
    grid = GridLayout(cols=2, spacing=dp(10), size_hint_y=None)
    grid.bind(minimum_height=grid.setter("height"))

    def show_steps(title, steps, sub=""):
        lines = [paint(title, "cyan", True)] + ([paint(sub, "white", True)] if sub else []) + [""] + \
                [bullet("orange", st) for st in steps]
        lines += ["", paint("Keep the link and screenshots of the fake profile before it is removed.", "grey")]
        out.show(lines)

    for name, steps in core.IMPERSONATION_STEPS.items():
        grid.add_widget(GradientButton(name, lambda n=name, s=steps: show_steps("Report a fake profile", s, n),
                                       kind="ghost"))
    grid.add_widget(GradientButton("My account was hacked", lambda: show_steps("Recover a hacked account",
                                                                                  core.HACKED_STEPS), kind="bad"))

    def copy_report():
        text = ("Someone is impersonating me. This account uses my name and photos without permission. "
                "Please review and remove it. Date: " + time.strftime("%Y-%m-%d"))
        Clipboard.copy(text)
        out.message("Report text copied. Paste it into the platform report form.", "green")

    out.message("Pick the platform where someone is pretending to be you. You get the exact report steps.")
    page.add_widget(panel(grid, GradientButton("Copy report text", copy_report, kind="ghost")))
    page.add_widget(out)


def build_safeword(page):
    out = ResultCard()
    state = {"word": ""}

    def make(n):
        state["word"] = core.safe_word(n)
        out.show([paint("Your family code word", "grey"), paint(state["word"], "cyan", True), "",
                  bullet("orange", "Share it in person only. Never type it in a chat."),
                  bullet("orange", "If a call or video asks for money or urgent help, ask for the code word."),
                  bullet("orange", "A cloned voice or deepfake video cannot know it. No code word, hang up."),
                  bullet("orange", "Then call the person back on their normal number.")])

    def copy():
        if state["word"]:
            Clipboard.copy(state["word"])
            out.message("Copied. Do not paste it into a chat.", "green")

    out.message("AI can clone a voice from a few seconds of audio. A secret word agreed with family beats it.")
    page.add_widget(panel(GradientButton("Generate 3-word code", lambda: make(3)),
                          GradientButton("Generate 4-word code", lambda: make(4), kind="ghost"),
                          GradientButton("Copy", copy, kind="ghost")))
    page.add_widget(out)


def flag_builder(items, intro, button, high_msg, tail, caption):
    """A tick-the-warning-signs tool: every ticked sign adds risk."""
    def build(page):
        out = ResultCard()
        rows = toggle_list(page, items, set(), lambda: None)

        def evaluate():
            chosen = {i for i, r in enumerate(rows) if r.checked}
            score = core.checklist_score(items, chosen)
            lines = [bullet(points_color(items[i][0]), items[i][1]) for i in sorted(chosen)]
            if not lines:
                lines.append(bullet("green", "No red flags ticked."))
            lines.append("")
            if score >= 40:
                lines.append(bullet("red", high_msg, True))
            lines.append(paint(tail, "grey"))
            out.show(lines, meter=(score, "HIGH RISK" if score >= 40 else "CAUTION" if score >= 15 else "LOW RISK",
                                   caption))

        out.message(intro)
        page.add_widget(panel(GradientButton(button, evaluate)))
        page.add_widget(out)
    return build


build_job = flag_builder(core.JOB_FLAGS, "Got a job offer online? Tick what applies to get a scam score.", "Evaluate offer",
                         "Looks like a job scam. Do not pay, do not send documents.",
                         "A real employer never charges you to start work.", "job scam risk")
build_shop = flag_builder(core.SHOP_FLAGS, "About to buy from an unknown shop or page? Tick the warning signs.",
                          "Evaluate shop", "Looks like a fake shop. Do not pay.",
                          "Pay by card with buyer protection or cash on delivery, never by transfer to a stranger.",
                          "fake shop risk")
build_wifi = flag_builder(core.WIFI_FLAGS, "On a public Wi-Fi? Tick what you see before you use it.", "Evaluate network",
                          "Do not use this network for logins. Use mobile data.",
                          "Use mobile data for banking. A VPN helps but does not fix a rogue network.",
                          "Wi-Fi risk")


def build_apkcheck(page):
    row = PathRow("APK file to inspect")
    out = ResultCard()

    def go():
        if not row.path:
            return out.message("Choose an APK file first.", "orange")
        out.message("Reading the APK...")

        def done(res, err):
            if err:
                return out.message(str(err) if isinstance(err, ValueError) else f"Error: {err}", "red")
            score, findings, info = res
            lines = [paint("Permissions  ", "grey") + paint(str(len(info["perms"])), "white"),
                     paint("Signed       ", "grey") + paint("yes" if info["signed"] else "NO", "green" if info["signed"] else "red")]
            if info["perms"]:
                lines.append(paint(", ".join(info["perms"][:14]), "grey"))
            lines.append("")
            if not findings:
                lines.append(bullet("green", "Nothing alarming inside this APK."))
            for pts, txt in findings:
                lines.append(bullet(points_color(pts), f"+{pts}  {txt}"))
            lines += ["", paint("Nothing was installed or run. Compare with the official download page before installing.",
                                "grey")]
            out.show(lines, meter=(score, "DANGEROUS" if score >= 60 else "RISKY" if score >= 30 else "LOOKS NORMAL",
                                   "APK risk"))

        run_bg(lambda: core.inspect_apk(row.path), done)

    out.message("Looks inside an APK before you install it: permissions, signature and dropper tricks.")
    page.add_widget(panel(row, GradientButton("Inspect APK", go)))
    page.add_widget(out)


def build_cleaner(page):
    url = Field("Link to clean")
    out = ResultCard()
    state = {"clean": ""}

    def go():
        try:
            cleaned, removed, warn = core.clean_link(url.text)
        except ValueError as e:
            return out.message(str(e), "orange")
        state["clean"] = cleaned
        lines = [paint("Clean link", "grey"), paint(escape_markup(cleaned[:300]), "cyan", True), ""]
        if removed:
            lines.append(bullet("green", f"Removed {len(removed)} tracker(s): " + ", ".join(removed[:8])))
        else:
            lines.append(bullet("green", "No trackers found."))
        for w in warn:
            lines.append(bullet("orange", escape_markup(w)))
        out.show(lines)

    def copy():
        if state["clean"]:
            Clipboard.copy(state["clean"])
            out.message("Clean link copied.", "green")

    out.message("Removes tracking parts (utm, fbclid, gclid...) so the link no longer follows you.")
    page.add_widget(panel(url, GradientButton("Clean link", go), GradientButton("Copy clean link", copy, kind="ghost")))
    page.add_widget(out)


def build_redactor(page):
    box = Field("Paste text with private data", multiline=True, height=dp(150))
    out = ResultCard()
    state = {"clean": ""}

    def go():
        if not box.text.strip():
            return
        clean, counts = core.redact_text(box.text[:50_000])
        state["clean"] = clean
        found = ", ".join(f"{n} {k}" for k, n in counts.items()) or "nothing"
        out.show([paint("Found: " + found, "green" if counts else "grey", True), "", escape_markup(clean[:3000])])

    def copy():
        if state["clean"]:
            Clipboard.copy(state["clean"])
            out.message("Safe text copied.", "green")

    out.message("Hides emails, phones, card numbers, IDs and IPs before you share text or send it to an AI.")
    page.add_widget(panel(box, GradientButton("Hide private data", go), GradientButton("Copy safe text", copy, kind="ghost")))
    page.add_widget(out)


def build_card(page):
    num = Field("Card number (never stored or sent)", password=True)
    out = ResultCard()

    def go():
        try:
            score, findings, info = core.check_card(num.text)
        except ValueError as e:
            return out.message(str(e), "orange")
        lines = [paint("Brand   ", "grey") + paint(info["brand"], "white", True),
                 paint("Digits  ", "grey") + paint(str(info["length"]), "white"),
                 paint("Number  ", "grey") + paint(info["masked"], "cyan"), ""]
        if not findings:
            lines.append(bullet("green", "The number is well formed (check digit correct)."))
        for pts, txt in findings:
            lines.append(bullet(points_color(pts), f"+{pts}  {txt}"))
        lines += ["", paint("This proves only that the number is well formed, not that the card is real or has money.",
                            "grey")]
        out.show(lines, meter=(score, "INVALID" if score >= 50 else "CHECK" if score >= 15 else "WELL FORMED", "validity risk"))
        num.text = ""

    out.message("Checks the check digit and brand offline. The number is cleared right after.")
    page.add_widget(panel(num, GradientButton("Check card number", go)))
    page.add_widget(out)


def build_crypto(page):
    addr = Field("Wallet address to check")
    mine = Field("Address you meant to use (optional)")
    out = ResultCard()

    def go():
        try:
            score, findings, info = core.check_crypto(addr.text, mine.text)
        except ValueError as e:
            return out.message(str(e), "orange")
        lines = [paint("Type    ", "grey") + paint(info["kind"], "white", True), ""]
        for pts, txt in findings:
            lines.append(bullet(points_color(pts), txt))
        lines += ["", paint("Crypto transfers cannot be reversed. Send a small test amount first.", "grey")]
        out.show(lines, meter=(score, "DANGER" if score >= 60 else "CHECK" if score >= 20 else "FORMAT OK", "address risk"))

    out.message("Validates a wallet address and catches address poisoning, where a look-alike address tricks you.")
    page.add_widget(panel(addr, mine, GradientButton("Check address", go)))
    page.add_widget(out)


def build_emergency(page):
    out = ResultCard()

    def show(title):
        steps = core.EMERGENCY[title]
        lines = [paint(title, "cyan", True), ""] + [bullet("orange", s) for s in steps]
        lines += ["", paint("Do the first step now. Speed matters more than perfection.", "grey")]
        out.show(lines)

    out.message("Something went wrong? Pick what happened and follow the steps in order.")
    for title in core.EMERGENCY:
        page.add_widget(GradientButton(title, lambda t=title: show(t), kind="bad" if "money" in title or "OTP" in title else "ghost"))
    page.add_widget(out)


def build_quiz(page):
    import random
    out = ResultCard()
    n = len(core.QUIZ)
    state = {"i": 0, "score": 0, "done": False, "order": list(range(n))}
    random.shuffle(state["order"])

    def render():
        if state["i"] >= n:
            pct = round(100 * state["score"] / n)
            label = "SCAM-PROOF" if pct >= 90 else "SHARP" if pct >= 70 else "KEEP TRAINING"
            out.show([paint(f"{state['score']} / {n}", "cyan", True), "",
                      paint("Scammers rely on speed and fear. When in doubt, stop and verify on a second channel.", "grey")],
                     meter=(100 - pct, label, "your risk"))
            return
        q = core.QUIZ[state["order"][state["i"]]]
        out.show([paint(f"{state['i'] + 1} / {n}", "grey"), "", q[0]])

    def answer(guess):
        if state["i"] >= n or state["done"]:
            return
        state["done"] = True
        q = core.QUIZ[state["order"][state["i"]]]
        ok = guess == q[1]
        state["score"] += 1 if ok else 0
        lines = [bullet("green" if ok else "red", "Correct." if ok else "Not quite.", True),
                 bullet("orange", "This was a scam." if q[1] else "This was legitimate."), paint(q[2], "grey")]
        out.show(lines)

    def nxt():
        if state["i"] >= n:
            state.update(i=0, score=0, done=False)
            random.shuffle(state["order"])
        elif state["done"]:
            state["i"] += 1
            state["done"] = False
        else:
            return out.message("Answer first.", "orange")
        render()

    page.add_widget(panel(GradientButton("This is a SCAM", lambda: answer(True), kind="bad"),
                          GradientButton("This looks SAFE", lambda: answer(False), kind="good"),
                          GradientButton("Next question", nxt, kind="ghost")))
    render()
    page.add_widget(out)


import shieldcore as sc


def ask_permissions(*names) -> bool:
    """Ask Android for runtime permissions (full names). Returns False when not on Android."""
    if platform != "android":
        return False
    try:
        from android.permissions import request_permissions
        request_permissions([n if "." in n else "android.permission." + n for n in names])
        return True
    except Exception:
        return False


def settings_grid(items):
    """Two-column grid of ghost buttons that open Android settings pages."""
    grid = GridLayout(cols=2, spacing=dp(10), size_hint_y=None)
    grid.bind(minimum_height=grid.setter("height"))
    for label, action in items:
        grid.add_widget(GradientButton(label, lambda a=action: sc.open_settings(a), kind="ghost"))
    return grid


def ai_explain(out, summary: str):
    """Send a findings summary to the AI analyst and show its plain-language explanation."""
    key = core.load_settings().get("ai_key", "")
    if not key:
        return out.message("Add your free Gemini key in Settings > AI key first.", "orange")
    out.message("Thinking...")
    ask = ("You are a mobile security analyst. A scan of an Android phone found the items below. Explain in simple words "
           "what is worrying, what is probably normal, and the exact steps to take. Be brief.\n\n" + summary[:6000])
    if i18n.is_ar():
        ask += "\n\nReply in Egyptian Arabic."

    def done(res, err):
        if err:
            return out.message(str(err) if isinstance(err, ValueError) else f"Failed: {type(err).__name__}", "red")
        out.show([escape_markup(res), "", paint("AI can be wrong. Treat it as a second opinion.", "grey")])

    run_bg(lambda: core.ai_ask(ask, key), done)


def risk_lines(ranked, floor=20, limit=8, with_vt=False):
    lines, summary = [], []
    for a in ranked[:limit]:
        if a["score"] < floor:
            break
        name, _ = severity(a["score"])
        extra = ""
        if with_vt and a.get("vt"):
            extra = f"  VT {a['vt'][0]}/{a['vt'][1]}"
        lines.append(bullet(name, f"{a['name'][:28]}  ({a['score']}){extra}", True))
        lines += [paint(r, "grey") for r in a["reasons"][:3]]
        summary.append(f"{a['name']} ({a['package']}) score {a['score']}: " + "; ".join(a["reasons"][:4]))
    return lines, summary


import wacore as wc


def wa_checklist():
    """Home screen progress for GUBA WhatsApp Guard. Honest progress, not a guarantee."""
    data = core.load_settings()
    used = set(data.get("used", []))
    items = [
        (core.auth_exists(), "App password", "Create it on first launch"),
        (wc.listener_enabled(), "Notification access", "Allow it in Live Guard"),
        (bool(data.get("wa_on")), "Live guard", "Turn it on in Live Guard"),
        ("acct" in used, "Account checkup", "Run the Account Guard checklist"),
        ("report" in used, "Report Kit", "Read the Report Kit once"),
        (bool(wc.load_ledger()["items"]), "Spam Ledger", "Add or collect your first number"),
        (bool(data.get("ai_key")), "AI analyst key", "Add a free Gemini key in Settings"),
    ]
    return round(100 * sum(1 for ok, _, _ in items if ok) / len(items)), items


core.protection_checklist = wa_checklist
CHECK_TOOL = None  # set after TOOLS is built


def copy_text(text, out, done_msg):
    try:
        Clipboard.copy(text)
        out.message(done_msg, "green")
    except Exception:
        out.message("Could not copy. Long-press the text instead.", "orange")


def read_share_text() -> str:
    """Text another app shared to GUBA (Share > GUBA). Consumed once."""
    if platform != "android":
        return ""
    try:
        from jnius import autoclass
        act = autoclass("org.kivy.android.PythonActivity").mActivity
        intent = act.getIntent()
        if intent is None or intent.getAction() != "android.intent.action.SEND":
            return ""
        text = intent.getStringExtra("android.intent.extra.TEXT") or ""
        intent.setAction("android.intent.action.MAIN")
        return str(text)
    except Exception:
        return ""


def deliver_share(app, text):
    if text and text.strip():
        app.sm.get_screen(f"tool{CHECK_TOOL}").pending = text.strip()
        app.open_tool(CHECK_TOOL)


def check_shared(app):
    deliver_share(app, read_share_text())


def bind_share(app):
    if platform != "android":
        return
    try:
        from android import activity

        def on_new_intent(intent):
            try:
                if intent.getAction() == "android.intent.action.SEND":
                    text = intent.getStringExtra("android.intent.extra.TEXT") or ""
                    Clock.schedule_once(lambda dt: deliver_share(app, str(text)), 0.2)
            except Exception:
                pass
        activity.bind(on_new_intent=on_new_intent)
    except Exception:
        pass


def open_whatsapp() -> bool:
    try:
        from jnius import autoclass
        ctx = sc.get_context()
        pm = ctx.getPackageManager()
        for pkg in wc.PACKAGES:
            intent = pm.getLaunchIntentForPackage(pkg)
            if intent is not None:
                intent.addFlags(autoclass("android.content.Intent").FLAG_ACTIVITY_NEW_TASK)
                ctx.startActivity(intent)
                return True
    except Exception:
        pass
    return False


def own_package() -> str:
    try:
        return str(sc.get_context().getPackageName())
    except Exception:
        return ""


def svc_start() -> bool:
    if platform != "android":
        return False
    try:
        from android import AndroidService
        AndroidService("GUBA WhatsApp Guard", "Watching WhatsApp notifications").start(str(core.DATA_DIR))
        return True
    except Exception:
        return False


def svc_stop() -> bool:
    if platform != "android":
        return False
    try:
        from android import AndroidService
        AndroidService("GUBA WhatsApp Guard", "").stop()
        return True
    except Exception:
        return False


def save_setting(key, value):
    s = core.load_settings()
    s[key] = value
    core.save_settings(s)


_wa_ctx = wc.new_context()


def drain_inbox():
    """Process whatever the listener collected (used by the app when it is open)."""
    rows = wc.take_inbox()
    if rows:
        wc.process_entries(rows, _wa_ctx, notify=False)


# ------------------------------------------------------------------ Live Guard
def build_wa_live(page):
    out = ResultCard()
    access, service = Chip(), Chip()
    cfg = wc.wa_settings()
    armed = {"wipe": False}

    def paint_status():
        ok = wc.listener_enabled()
        access.set("GRANTED" if ok else "NOT GRANTED", GOOD_C if ok else ORANGE_C)
        on = wc.wa_settings()["on"]
        service.set("LIVE" if on else "OFF", GOOD_C if on else DIM)

    def refresh(*_):
        drain_inbox()
        lines = []
        for e in wc.wa_events(14):
            name = {"wa": "orange", "error": "red"}.get(e["kind"], "grey")
            if e["score"] >= 60:
                name = "red"
            lines.append(bullet(name, f"{sc.ago(e['t'])}  {e['title']}", True))
            if e["detail"]:
                lines.append(paint(escape_markup(e["detail"][:110]), "grey"))
        if not lines:
            lines.append(paint("No alerts yet. Flagged WhatsApp messages appear here and as notifications.", "grey"))
        out.show(lines)
        paint_status()

    def allow_access():
        if not sc.open_settings("android.settings.ACTION_NOTIFICATION_LISTENER_SETTINGS"):
            out.message("Notification access settings open on Android only.", "orange")

    def restricted_help():
        out.show([paint("If Android refuses to let you switch it on:", "cyan", True), "",
                  bullet("orange", "Tap Open app info below."),
                  bullet("orange", "Tap the three dots at the top right."),
                  bullet("orange", "Choose Allow restricted settings and confirm."),
                  bullet("orange", "Go back and turn on notification access for GUBA WhatsApp Guard."),
                  "", paint("Android blocks this for apps installed from outside the Play Store until you allow it once.", "grey")])

    def app_info():
        sc.open_settings("android.settings.APPLICATION_DETAILS_SETTINGS", own_package())

    def turn_on():
        if platform == "android" and not wc.listener_enabled():
            out.message("First allow notification access (step 1). Without it the guard hears nothing.", "orange")
            return
        ask_permissions("POST_NOTIFICATIONS")
        save_setting("wa_on", True)
        if not svc_start() and platform == "android":
            save_setting("wa_on", False)
            out.message("Could not start the background service.", "red")
        elif platform != "android":
            save_setting("wa_on", False)
            out.message("The guard runs on Android only.", "orange")
        else:
            sc.add_event("wainfo", "WhatsApp Guard turned on", "Listening for WhatsApp notifications")
            Clock.schedule_once(refresh, 1.5)
        paint_status()

    def turn_off():
        save_setting("wa_on", False)
        svc_stop()
        sc.add_event("wainfo", "WhatsApp Guard turned off", "Turned off by you")
        refresh()

    def test_alert():
        sample = {"t": int(time.time() * 1000), "pkg": "com.whatsapp", "title": "+1 555 010 0199",
                  "text": "Hi, I sent you a 6-digit code by mistake. Please send me the code now, it is urgent",
                  "group": False}
        p = Path(core.DATA_DIR) / wc.INBOX
        with open(p, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(sample) + "\n")
        if wc.wa_settings()["on"]:
            out.message("Test message sent into the guard. Wait a few seconds, then tap Refresh.", "green")
        else:
            drain_inbox()
            refresh()

    def clear_data():
        if not armed["wipe"]:
            armed["wipe"] = True
            return out.message("Tap Erase collected data again to confirm. This deletes the ledger and the alert log.", "orange")
        armed["wipe"] = False
        wc.wipe_collected()
        refresh()

    out.message("Reads the text of new WhatsApp notifications on this phone and flags scams, spam and floods.")
    page.add_widget(panel(
        Txt(paint("PRIVACY", "cyan", True), size=11),
        Txt("GUBA reads only the notification text WhatsApp shows on this phone. It stays here, is never sent anywhere, "
            "and GUBA cannot read old chats, reply, or report for you.", size=13, color=SOFT2),
        Txt("Muted chats, or chats with notifications turned off, are not seen.", size=13, color=SOFT2)))
    row1 = BoxLayout(size_hint_y=None, height=dp(34), spacing=dp(10))
    row1.add_widget(Txt("NOTIFICATION ACCESS", size=11, color=MUTED, bold=True))
    row1.add_widget(access)
    row2 = BoxLayout(size_hint_y=None, height=dp(34), spacing=dp(10))
    row2.add_widget(Txt("GUARD", size=11, color=MUTED, bold=True))
    row2.add_widget(service)
    page.add_widget(panel(row1, row2,
                          GradientButton("1. Allow notification access", allow_access, kind="ghost"),
                          GradientButton("Stuck? Restricted settings help", restricted_help, kind="ghost"),
                          GradientButton("Open app info", app_info, kind="ghost"),
                          GradientButton("2. Turn ON the guard", turn_on),
                          GradientButton("Turn OFF", turn_off, kind="ghost"),
                          GradientButton("Battery settings (allow background)", lambda: sc.open_settings(
                              "android.settings.IGNORE_BATTERY_OPTIMIZATION_SETTINGS"), kind="ghost")))
    t1 = ToggleRow("Notify me when a message is flagged", lambda: save_setting("wa_notify", t1.checked), checked=cfg["notify"])
    t2 = ToggleRow("Add flagged numbers to my Spam Ledger", lambda: save_setting("wa_auto_ledger", t2.checked),
                   checked=cfg["auto_ledger"])
    page.add_widget(t1)
    page.add_widget(t2)
    page.add_widget(panel(Txt("ALERT LOG", size=11, color=MUTED, bold=True), out,
                          GradientButton("Refresh", refresh, kind="ghost"),
                          GradientButton("Send test alert", test_alert, kind="ghost"),
                          GradientButton("Erase collected data", clear_data, kind="bad")))
    ticker = {"ev": None}

    def on_enter():
        refresh()
        ticker["ev"] = Clock.schedule_interval(refresh, 6)

    def on_leave():
        if ticker["ev"] is not None:
            ticker["ev"].cancel()
            ticker["ev"] = None

    page.on_enter, page.on_leave = on_enter, on_leave


# ------------------------------------------------------------------ Overview
def build_wa_overview(page):
    out = ResultCard()

    def refresh(*_):
        drain_inbox()
        st = wc.load_state()
        led = wc.ledger_stats()
        week = wc.week_counts()
        top = max([c for _, c in week] + [1])
        lines = [paint("Messages checked", "grey") + "  " + paint(str(st.get("seen", 0)), "white", True),
                 paint("Scams caught", "grey") + "  " + paint(str(st.get("scam", 0)), "red", True),
                 paint("Spam caught", "grey") + "  " + paint(str(st.get("spam", 0)), "orange", True),
                 paint("Numbers in ledger", "grey") + "  " + paint(str(led["total"]), "cyan", True),
                 paint("Still to report", "grey") + "  " + paint(str(led["open"]), "yellow", True), "",
                 paint("LAST 7 DAYS", "grey", True)]
        for name, c in week:
            lines.append(paint(name, "grey") + "  " + paint("#" * max(0, round(14 * c / top)) if c else "-", "b388ff") +
                         "  " + paint(str(c), "white"))
        worst = led["open"]
        if worst:
            lines += ["", paint("Open the Spam Ledger and report these numbers inside WhatsApp.", "grey")]
        if not wc.listener_enabled() and platform == "android":
            lines += ["", bullet("orange", "The guard cannot hear WhatsApp yet. Open Live Guard and allow notification access.", True)]
        guard = wc.wa_settings()["on"]
        out.show(lines, meter=(min(100, led["open"] * 12 + st.get("scam", 0) * 3), "GUARD ON" if guard else "GUARD OFF",
                               "exposure"))

    out.message("Loading...")
    page.add_widget(out)
    page.add_widget(panel(GradientButton("Refresh", refresh, kind="ghost")))
    page.on_enter = refresh


# ------------------------------------------------------------------ Check message
def build_wa_check(page):
    box = Field("Paste the WhatsApp message here", multiline=True, height=dp(140))
    num = Field("Sender number (optional)")
    out = ResultCard()
    last = {"key": "", "cat": "", "snip": ""}

    def paste():
        try:
            box.text = Clipboard.paste() or ""
        except Exception:
            out.message("Could not read the clipboard. Long-press the box and paste.", "orange")

    def check(text=None):
        if text is not None:
            box.text = text
        body = box.text.strip()
        if not body and not num.text.strip():
            return
        entry = {"title": num.text.strip(), "text": body[:3000], "group": False}
        res = wc.classify_entry(entry, wc.new_context(), wc.load_ledger())
        lines = []
        if res["reasons"]:
            lines += [bullet("red" if res["score"] >= 55 else "orange", r) for r in res["reasons"]]
        else:
            lines.append(bullet("green", "No common WhatsApp scam patterns found."))
        key = wc.number_key(num.text)
        last.update(key=key if 6 <= len(key) <= 15 else "", cat=wc.guess_category(res), snip=body[:90])
        if last["key"]:
            try:
                ps, pf, info = core.analyze_phone(num.text)
                lines += ["", paint("Number", "grey") + "  " + paint(info["normalized"] or wc.show_number(key), "cyan", True)]
                if info["country"]:
                    lines.append(paint("Country", "grey") + "  " + paint(info["country"], "white"))
                for pts, txt in pf:
                    lines.append(bullet(points_color(pts), txt))
            except ValueError:
                pass
        if res["urls"]:
            lines += ["", paint("Links found (not opened):", "grey")] + [paint(u[:70], "cyan") for u in res["urls"][:5]]
        lines.append("")
        if res["score"] >= 30:
            lines += [bullet("red", "Do not click links, send codes or send money.", True),
                      bullet("orange", "Block and report the sender inside WhatsApp (see Report Kit)."),
                      bullet("orange", "Save the number to your Spam Ledger below.")]
        else:
            lines.append(paint("A low score does not prove it is safe. If it asks for money or codes, verify by a normal call.", "grey"))
        lines += ["", paint("GUBA checks only the text and the shape of the number. It never looks up who owns a number.", "grey")]
        out.show(lines, meter=(res["score"], "VERY LIKELY A SCAM" if res["score"] >= 55 else "SUSPICIOUS" if res["score"] >= 30
                               else "NO CLEAR SCAM SIGNS", "scam likelihood"))

    def save():
        if not last["key"]:
            return out.message("Type the sender number first, then check.", "orange")
        try:
            wc.ledger_add(last["key"], last["cat"] or "Other", evidence=last["snip"])
        except ValueError as e:
            return out.message(str(e), "orange")
        out.message("Saved to your Spam Ledger.", "green")

    out.message("Paste a message you got on WhatsApp, or share it to GUBA from WhatsApp. Works with English and Arabic.")
    page.add_widget(panel(box, num, GradientButton("Check message", lambda: check()),
                          GradientButton("Paste from clipboard", paste, kind="ghost"),
                          GradientButton("Save number to Spam Ledger", save, kind="ghost")))
    page.add_widget(out)
    page.api = {"scan": lambda text: check(text)}


# ------------------------------------------------------------------ Link check
def build_wa_link(page):
    box = Field("WhatsApp link or any link (wa.me, chat.whatsapp.com...)")
    out = ResultCard()

    def check(text=None):
        if text is not None:
            box.text = text
        try:
            score, findings, kind = wc.analyze_wa_link(box.text)
        except ValueError as e:
            return out.message(str(e), "orange")
        lines = [paint("Type", "grey") + "  " + paint(kind, "cyan", True), ""]
        if not findings:
            lines.append(bullet("green", "No warning signs in the address."))
        for pts, txt in findings:
            lines.append(bullet(points_color(pts), f"+{pts}  {txt}"))
        lines += ["", paint("The link was not opened. A safe-looking address can still lead to a bad page.", "grey")]
        out.show(lines, meter=(score, "DANGEROUS" if score >= 60 else "SUSPICIOUS" if score >= 30 else "LOOKS NORMAL", "link risk"))

    def paste():
        try:
            box.text = Clipboard.paste() or ""
        except Exception:
            out.message("Could not read the clipboard. Long-press the box and paste.", "orange")

    out.message("Checks group invites, wa.me chat links, channels and look-alike WhatsApp sites. Nothing is opened.")
    page.add_widget(panel(box, GradientButton("Check link", lambda: check()),
                          GradientButton("Paste from clipboard", paste, kind="ghost")))
    page.add_widget(out)
    page.api = {"scan": lambda text: check(text)}


# ------------------------------------------------------------------ Account guard
build_wa_account = flag_builder(
    wc.WA_PRIVACY_FLAGS, "Open WhatsApp Settings and tick every line that is true for you.", "Check my account",
    "Your account is easy to hijack or spam. Fix the ticked items first.",
    "Settings, Privacy and Settings, Account in WhatsApp hold every one of these switches.", "account exposure")


# ------------------------------------------------------------------ Spam ledger
def build_wa_ledger(page):
    out = ResultCard()
    num = Field("Phone number (e.g. 01012345678 or +44...)")
    note = Field("Short note (optional)")
    state = {"cat": 0, "wipe": False}
    cat_btn = GradientButton(wc.SPAM_CATS[0], lambda: cycle(), kind="ghost")

    def cycle():
        state["cat"] = (state["cat"] + 1) % len(wc.SPAM_CATS)
        cat_btn.text = wc.SPAM_CATS[state["cat"]]

    def listing(*_):
        st = wc.ledger_stats()
        lines = [paint("Numbers", "grey") + "  " + paint(str(st["total"]), "white", True),
                 paint("Reported", "grey") + "  " + paint(str(st["reported"]), "green", True),
                 paint("Still to report", "grey") + "  " + paint(str(st["open"]), "orange", True), ""]
        rows = wc.ledger_rows()
        for r in rows[:25]:
            color = "green" if r["reported"] else "orange"
            lines.append(bullet(color, f"{wc.show_number(r['key'])}   x{r['count']}", True))
            lines.append(paint(r["cat"], "grey"))
        if not rows:
            lines.append(paint("Empty. Numbers the guard flags are added here, or add one yourself.", "grey"))
        out.show(lines)

    def need_number():
        key = wc.number_key(num.text)
        if not 6 <= len(key) <= 15:
            out.message("Type a phone number first.", "orange")
            return ""
        return key

    def add():
        try:
            key = wc.ledger_add(num.text, wc.SPAM_CATS[state["cat"]], note.text.strip())
        except ValueError as e:
            return out.message(str(e), "orange")
        listing()

    def reported():
        key = need_number()
        if key:
            wc.ledger_mark_reported(key)
            listing()

    def remove():
        key = need_number()
        if key:
            wc.ledger_remove(key)
            listing()

    def proof():
        key = need_number()
        if not key:
            return
        try:
            out.show([escape_markup(line) for line in wc.report_text(key).splitlines()])
        except ValueError as e:
            out.message(str(e), "orange")

    def export():
        copy_text(wc.ledger_export(), out, "Ledger copied. Paste it into Notes to keep it.")

    def import_():
        try:
            n = wc.ledger_import(Clipboard.paste() or "")
        except Exception:
            return out.message("Could not read the clipboard.", "orange")
        out.message("Imported from the clipboard.", "green") if n else out.message("No numbers found on the clipboard.", "orange")
        if n:
            Clock.schedule_once(listing, 1.2)

    def clear():
        if not state["wipe"]:
            state["wipe"] = True
            return out.message("Tap Clear ledger again to confirm.", "orange")
        state["wipe"] = False
        wc.ledger_clear()
        listing()

    page.add_widget(panel(Txt("ADD OR FIND A NUMBER", size=11, color=MUTED, bold=True), num, note,
                          Txt("CATEGORY (tap to change)", size=11, color=MUTED, bold=True), cat_btn,
                          GradientButton("Add to ledger", add),
                          GradientButton("Show proof for this number", proof, kind="ghost"),
                          GradientButton("Mark as reported", reported, kind="ghost"),
                          GradientButton("Remove this number", remove, kind="ghost")))
    page.add_widget(panel(Txt("YOUR LIST", size=11, color=MUTED, bold=True), out,
                          GradientButton("Refresh", listing, kind="ghost"),
                          GradientButton("Copy whole ledger", export, kind="ghost"),
                          GradientButton("Import from clipboard", import_, kind="ghost"),
                          GradientButton("Clear ledger", clear, kind="bad")))
    page.on_enter = listing


# ------------------------------------------------------------------ Report kit
def build_wa_report(page):
    out = ResultCard()
    num = Field("Number for the proof summary (optional)")

    def show(title):
        steps = wc.REPORT_FLOWS[title]
        lines = [paint(title, "cyan", True), ""] + [bullet("orange", s) for s in steps]
        out.show(lines)

    def tips():
        out.show([paint("Good habits", "cyan", True), ""] + [bullet("green", t) for t in wc.REPORT_TIPS])

    def summary():
        key = wc.number_key(num.text)
        try:
            text = wc.report_text(key)
        except ValueError:
            return out.message("That number is not in your Spam Ledger yet. Add it first.", "orange")
        copy_text(text, out, "Proof summary copied. Keep it or give it to the police or your bank.")

    def go():
        if not open_whatsapp():
            out.message("Could not open WhatsApp on this phone.", "orange")

    out.message("Pick what you want to report. You do the report inside WhatsApp; GUBA shows the exact steps.")
    for title in wc.REPORT_FLOWS:
        page.add_widget(GradientButton(title, lambda t=title: show(t), kind="ghost"))
    page.add_widget(panel(GradientButton("Good habits", tips, kind="ghost"), GradientButton("Open WhatsApp", go)))
    page.add_widget(panel(Txt("PROOF SUMMARY", size=11, color=MUTED, bold=True), num,
                          GradientButton("Copy proof summary", summary)))
    page.add_widget(out)


# ------------------------------------------------------------------ Hijack rescue
def build_wa_hijack(page):
    out = ResultCard()

    def show(title):
        lines = [paint(title, "cyan", True), ""] + [bullet("orange", s) for s in wc.HIJACK[title]]
        lines += ["", paint("Do the first step now. Speed matters more than perfection.", "grey")]
        out.show(lines)

    out.message("Pick what happened and follow the steps in order.")
    for title in wc.HIJACK:
        page.add_widget(GradientButton(title, lambda t=title: show(t), kind="bad" if "money" in title or "code" in title else "ghost"))
    page.add_widget(out)


# ------------------------------------------------------------------ Scam patterns
def build_wa_patterns(page):
    out = ResultCard()

    def show(title):
        how, why, todo = wc.PATTERNS[title]
        out.show([paint(title, "cyan", True), "", bullet("red", how), bullet("orange", why), bullet("green", todo, True)])

    out.message("Pick a scam to see how it works and what to do.")
    grid = GridLayout(cols=2, spacing=dp(10), size_hint_y=None)
    grid.bind(minimum_height=grid.setter("height"))
    for title in wc.PATTERNS:
        grid.add_widget(GradientButton(title, lambda t=title: show(t), kind="ghost", height=dp(64)))
    page.add_widget(panel(grid))
    page.add_widget(out)


# ------------------------------------------------------------------ WhatsApp Web (official site in an in-app window)
WEB_URL = "https://web.whatsapp.com/"


def web_call(method, *args):
    """Call the Java helper WaWeb. Returns None when not on Android or on any failure."""
    if platform != "android":
        return None
    try:
        from jnius import autoclass
        cls = autoclass("org.guba.whatsguard.WaWeb")
        act = autoclass("org.kivy.android.PythonActivity").mActivity
        return getattr(cls, method)(act, *args)
    except Exception:
        return None


def wa_web_back() -> bool:
    """Android back key: close or step back inside WhatsApp Web when it is open."""
    return bool(web_call("back"))


def build_wa_web(page):
    out = ResultCard()
    armed = {"clear": False}

    def open_web():
        if platform != "android":
            return out.message("WhatsApp Web opens inside the Android app only.", "orange")
        if web_call("open", WEB_URL) is None and not wc_web_ok():
            return out.message("Could not open the web window on this phone.", "red")
        out.message("Opening WhatsApp Web...", "green")

    def wc_web_ok():
        try:
            from jnius import autoclass
            autoclass("org.guba.whatsguard.WaWeb")
            return True
        except Exception:
            return False

    def reload_web():
        web_call("reload")

    def close_web():
        web_call("close")

    def logout():
        if not armed["clear"]:
            armed["clear"] = True
            return out.message("Tap Log out of this phone again to confirm. You will need to scan a new QR code.", "orange")
        armed["clear"] = False
        web_call("clear")
        out.message("The web session on this phone was erased.", "green")

    out.show([paint("How to log in with the QR code", "cyan", True), "",
              bullet("orange", "Tap Open WhatsApp Web. WhatsApp shows its own QR code."),
              bullet("orange", "On ANOTHER phone open WhatsApp, then Settings, then Linked devices."),
              bullet("orange", "Tap Link a device and scan the QR code."),
              bullet("orange", "Only one phone? On the web page choose Link with phone number and type the code in WhatsApp."),
              "", paint("A phone cannot scan a QR code shown on its own screen.", "grey"),
              paint("The page is the official WhatsApp site. GUBA never sees the QR, the chats or the messages.", "grey"),
              paint("Pinch to zoom. The back key steps back, then closes the window.", "grey")])
    page.add_widget(panel(GradientButton("Open WhatsApp Web", open_web),
                          GradientButton("Reload page", reload_web, kind="ghost"),
                          GradientButton("Close WhatsApp Web", close_web, kind="ghost"),
                          GradientButton("Log out of this phone", logout, kind="bad")))
    page.add_widget(out)
    page.add_widget(Txt("Sending files, photos, calls and web notifications are not supported in this window.", size=12, color=MUTED))


# ------------------------------------------------------------------ Broken phone rescue
def build_wa_rescue(page):
    out = ResultCard()

    def show(title):
        lines = [paint(title, "cyan", True), ""] + [bullet("orange", s) for s in wc.RESCUE[title]]
        lines += ["", paint("WhatsApp only lets the phone that owns the account approve a new device. These are the real ways in.", "grey")]
        out.show(lines)

    out.message("Phone screen broken and you need WhatsApp back? Pick your case.")
    for title in wc.RESCUE:
        page.add_widget(GradientButton(title, lambda t=title: show(t), kind="ghost"))
    page.add_widget(out)


TOOLS = [
    ("Guard Overview", "Your protection at a glance", "Shows if the guard is on, how many scam and spam messages were caught and your weekly trend.",
     "shield", "Guard", build_wa_overview, "overview"),
    ("WhatsApp Web", "Official WhatsApp Web with QR", "Opens the official WhatsApp Web inside the app. Log in by scanning the QR code from another phone.",
     "globe", "Guard", build_wa_web, "web"),
    ("Live Guard", "Watches WhatsApp for you", "Reads the text of new WhatsApp notifications on this phone and warns you about scams, spam and floods. Nothing leaves your phone.",
     "alert", "Guard", build_wa_live, "live"),
    ("Check Message", "Is this chat a scam?", "Paste or share a WhatsApp message and number to get a scam verdict.",
     "chat", "Guard", build_wa_check, "check"),
    ("WhatsApp Link Check", "Invites and fake updates", "Checks wa.me, group invite and look-alike WhatsApp links offline.",
     "link", "Guard", build_wa_link, "wlink"),
    ("Account Guard", "Lock down your WhatsApp", "A checklist of the WhatsApp settings that protect you from spam and takeover.",
     "lock", "Guard", build_wa_account, "acct"),
    ("Spam Ledger", "Your private spam list", "Keeps the numbers that bothered you, with proof and status. Copy it any time.",
     "note", "Report", build_wa_ledger, "ledger"),
    ("Report Kit", "Report and block the right way", "Exact steps to report numbers, messages, groups, channels and callers inside WhatsApp, plus a proof summary.",
     "docwarn", "Report", build_wa_report, "report"),
    ("Broken Phone Rescue", "Screen broken? Get WhatsApp back", "Steps to log in to your own WhatsApp when the phone screen is broken or you cannot receive the SMS code.",
     "alert", "Report", build_wa_rescue, "rescue"),
    ("Hijack Rescue", "Code stolen or account taken?", "Step by step recovery when someone asks for your WhatsApp code or takes your account.",
     "key", "Report", build_wa_hijack, "hijack"),
    ("Scam Patterns", "Know the tricks", "Ten WhatsApp scams explained: how they work and what to do.",
     "sparkle", "Learn", build_wa_patterns, "patterns"),
    ("Link Scanner", "Is this link a trap?", "Checks a link for phishing signs without opening it.",
     "link", "Scams & phishing", build_links, "links"),
    ("APK Inspector", "Check before installing", "Looks inside an APK file for dangerous permissions, missing signature and dropper tricks.",
     "docwarn", "Device & apps", build_apkcheck, "apkcheck"),
    ("AI Analyst", "Ask about anything", "An AI analyst reviews a message, link, email or log and tells you what to do.",
     "sparkle", "Smart tools", build_ai, "ai"),
    ("Scam Quiz", "Train your eye", "Ten real-life scam situations. Decide scam or safe and learn why.",
     "sparkle", "Smart tools", build_quiz, "quiz"),
    ("Settings", "Keys and password", "VirusTotal key, app password and file access.",
     "cog", "Settings", build_settings, "settings"),
]
TOOL_INDEX = {t[6]: i for i, t in enumerate(TOOLS)}
LINK_TOOL = TOOL_INDEX["wlink"]
CHECK_TOOL = TOOL_INDEX["check"]
SETTINGS_TOOL = TOOL_INDEX["settings"]


# ============================================================== android helpers

def request_permissions_on_start():
    if platform != "android":
        return
    try:
        from android.permissions import Permission, request_permissions
        wanted = [Permission.READ_EXTERNAL_STORAGE, Permission.WRITE_EXTERNAL_STORAGE]
        for extra in ("READ_MEDIA_IMAGES", "ACCESS_MEDIA_LOCATION"):
            if hasattr(Permission, extra):
                wanted.append(getattr(Permission, extra))
        request_permissions(wanted)
    except Exception:
        pass


def request_all_files_access() -> bool:
    try:
        from jnius import autoclass
        Intent = autoclass("android.content.Intent")
        Settings = autoclass("android.provider.Settings")
        Uri = autoclass("android.net.Uri")
        activity = autoclass("org.kivy.android.PythonActivity").mActivity
        intent = Intent(Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION,
                        Uri.parse("package:" + activity.getPackageName()))
        activity.startActivity(intent)
        return True
    except Exception:
        return False


# ========================================================================= screens

def vertical_scroll(padding):
    """ScrollView + auto-height column. Returns (scroll, column)."""
    column = GridLayout(cols=1, size_hint_y=None, spacing=dp(14), padding=padding)
    column.bind(minimum_height=column.setter("height"))
    scroll = ScrollView(do_scroll_x=False, bar_width=dp(3), bar_color=(1, 1, 1, .25), bar_inactive_color=(1, 1, 1, .08))
    scroll.add_widget(column)
    return scroll, column


def greeting() -> str:
    hour = time.localtime().tm_hour
    return "Good morning" if 5 <= hour < 12 else "Good afternoon" if 12 <= hour < 18 else "Good evening"


class LoginScreen(Screen):
    LOCK_SECONDS = 30

    def __init__(self, on_ok, **kw):
        super().__init__(**kw)
        paint_background(self)
        self.aurora = Aurora()
        self.add_widget(self.aurora)
        self.on_ok = on_ok
        self.first_run = not core.auth_exists()
        self.attempts, self.locked_until = 0, 0.0
        scroll, col = vertical_scroll((dp(22), dp(34), dp(22), dp(30)))

        logo_row = BoxLayout(size_hint_y=None, height=dp(150))
        self.logo = PulseLogo()
        logo_row.add_widget(Widget())
        logo_row.add_widget(self.logo)
        logo_row.add_widget(Widget())
        col.add_widget(logo_row)
        col.add_widget(Txt("GUBA", size=38, bold=True, halign="center"))
        col.add_widget(Txt(paint("W H A T S A P P", "cyan", True), size=13, halign="center"))
        col.add_widget(Widget(size_hint_y=None, height=dp(4)))
        col.add_widget(Txt(i18n.tr(greeting()) + ". " + i18n.tr("Let's protect this phone." if self.first_run else "Welcome back."),
                           size=15, color=MUTED, halign="center"))

        self.user = Field("Username")
        self.user.text = core.USERNAME if self.first_run else ""
        self.pw = SecretField("Create a password (min 8)" if self.first_run else "Password")
        self.pw2 = SecretField("Confirm password")
        self.strength = Bar(height=dp(6))
        self.strength_text = Txt("", size=12, color=MUTED)
        self.status = Txt("", size=13, halign="center")
        for f in (self.pw.field, self.pw2.field):
            f.bind(on_text_validate=lambda *_: self.submit())
        self.card = Card(fill=GLASS, border=GLASS_BORDER, radius=22, padding=dp(18))
        self.card.add_widget(Txt("CREATE YOUR PASSWORD" if self.first_run else "SIGN IN", size=11, color=MUTED, bold=True))
        self.card.add_widget(self.user)
        self.card.add_widget(self.pw)
        if self.first_run:
            self.card.add_widget(self.strength)
            self.card.add_widget(self.strength_text)
            self.card.add_widget(self.pw2)
            self.pw.field.bind(text=self._rate)
        self.card.add_widget(GradientButton("Create password" if self.first_run else "Unlock", self.submit, height=dp(54)))
        self.card.add_widget(self.status)
        col.add_widget(Widget(size_hint_y=None, height=dp(6)))
        col.add_widget(self.card)

        badges = BoxLayout(size_hint_y=None, height=dp(30), spacing=dp(8))
        badges.add_widget(Widget())
        for text, color in (("Encrypted", GOOD_C), ("On-device", ACCENT), ("No tracking", BRAND_A)):
            chip = Chip()
            chip.set(text, color)
            badges.add_widget(chip)
        badges.add_widget(Widget())
        col.add_widget(badges)
        col.add_widget(Txt("Your data stays on this phone.", size=12, color=DIM, halign="center"))
        self.add_widget(scroll)

    def on_pre_enter(self, *args):
        self.aurora.start()
        self.logo.start()

    def on_leave(self, *args):
        self.aurora.stop()
        self.logo.stop()

    def _rate(self, _w, value):
        if not value:
            self.strength.set(0, MUTED)
            self.strength_text.text = ""
            return
        bits, _notes = core.password_entropy(value)
        label, _ = core.strength_label(bits)
        _name, col = severity(100 - int(min(100, bits / 1.2)))
        self.strength.set(min(1.0, bits / 100), col)
        self.strength_text.text = paint(f"Strength: {label.title()}", _name)

    def submit(self):
        now = time.time()
        if now < self.locked_until:
            return self.fail(f"Locked. Try again in {int(self.locked_until - now) + 1}s.")
        if self.first_run:
            if self.pw.text != self.pw2.text:
                return self.fail("Passwords do not match.")
            try:
                core.create_password(self.pw.text)
            except ValueError as e:
                return self.fail(str(e))
            self.first_run = False
            return self.success()
        if core.check_login(self.user.text, self.pw.text):
            self.attempts = 0
            return self.success()
        self.attempts += 1
        if self.attempts >= 5:
            self.attempts, self.locked_until = 0, now + self.LOCK_SECONDS
            return self.fail(f"Too many attempts. Locked for {self.LOCK_SECONDS} seconds.")
        self.fail(f"Wrong username or password ({5 - self.attempts} tries left)")

    def fail(self, msg):
        self.status.text = paint(msg, "red", True)
        Animation.cancel_all(self.card._bc)
        self.card._bc.rgba = BAD_C
        Animation(rgba=GLASS_BORDER, duration=1.0).start(self.card._bc)

    def success(self):
        self.pw.text = self.pw2.text = ""
        self.status.text = ""
        self.on_ok()


class ToolTile(ButtonBehavior, Card):
    def __init__(self, name, desc, icon, index, **kw):
        super().__init__(radius=18, auto_height=False, height=dp(138), padding=dp(14), spacing=dp(6), **kw)
        self.add_widget(Icon(icon, px=40, colors=TILE_GRADIENTS[index % len(TILE_GRADIENTS)]))
        self.add_widget(Txt(name, size=14, bold=True))
        self.add_widget(Txt(desc, size=11, color=MUTED))
        self.bind(state=self._press)

    def _press(self, *_):
        if self._fc is not None:
            self._fc.rgba = SURFACE_HI if self.state == "down" else self.fill


QUICK_ACTIONS = [("WhatsApp Web", "globe", "web"), ("Live Guard", "alert", "live"),
                 ("Check Message", "chat", "check"), ("Spam Ledger", "note", "ledger")]


class HomeScreen(Screen):
    def __init__(self, open_tool, quick_scan, **kw):
        super().__init__(**kw)
        paint_background(self)
        self.open_tool = open_tool
        self.add_widget(Aurora(animate=False))
        scroll, col = vertical_scroll((dp(18), dp(20), dp(18), dp(36)))

        head = BoxLayout(size_hint_y=None, height=dp(54), spacing=dp(12))
        head.add_widget(Icon("shield", px=48, pos_hint={"center_y": .5}))
        titles = BoxLayout(orientation="vertical", spacing=dp(2))
        self.hello = Txt(greeting(), size=12, color=MUTED)
        titles.add_widget(self.hello)
        titles.add_widget(Txt("WhatsApp Guard", size=22, bold=True))
        head.add_widget(titles)
        gear = IconButton("cog", px=44, colors=(SURFACE_HI, SURFACE_HI), pos_hint={"center_y": .5})
        gear.bind(on_release=lambda *_: open_tool(SETTINGS_TOOL))
        head.add_widget(gear)
        col.add_widget(head)

        # protection level
        status = Card(gradient=(HERO_TOP, HERO_BOTTOM), border=HERO_BORDER, radius=22, padding=dp(16))
        row = BoxLayout(size_hint_y=None, height=dp(112), spacing=dp(16))
        self.ring = Ring(thickness=9, size=(dp(104), dp(104)), pos_hint={"center_y": .5})
        row.add_widget(self.ring)
        side = BoxLayout(orientation="vertical", spacing=dp(4))
        self.level = Txt("", size=18, bold=True)
        self.next_step = Txt("", size=12, color=SOFT)
        side.add_widget(self.level)
        side.add_widget(self.next_step)
        row.add_widget(side)
        status.add_widget(row)
        status.add_widget(GradientButton("View checklist", self.show_checklist, kind="ghost", height=dp(42)))
        col.add_widget(status)
        audit = GradientButton("Run Guardian full audit", lambda: open_tool(TOOL_INDEX["audit"]), height=dp(56))
        col.add_widget(audit)

        # quick link scan
        hero = Card(radius=20, padding=dp(16))
        hero.add_widget(Txt("Check a link before you open it", size=16, bold=True))
        self.quick = Field("https://...")
        hero.add_widget(self.quick)
        btns = BoxLayout(size_hint_y=None, height=dp(48), spacing=dp(10))
        btns.add_widget(GradientButton("Paste", self.paste, kind="ghost", size_hint_x=None, width=dp(92), height=dp(48)))
        btns.add_widget(GradientButton("Scan link", lambda: quick_scan(self.quick.text.strip()), height=dp(48)))
        hero.add_widget(btns)
        col.add_widget(hero)

        # shortcuts
        grid = GridLayout(cols=4, spacing=dp(10), size_hint_y=None)
        grid.bind(minimum_height=grid.setter("height"))
        for label, icon, tool_id in QUICK_ACTIONS:
            idx = TOOL_INDEX[tool_id]
            qa = QuickAction(label, icon, TILE_GRADIENTS[idx % len(TILE_GRADIENTS)])
            qa.bind(on_release=lambda _w, i=idx: open_tool(i))
            grid.add_widget(qa)
        col.add_widget(grid)

        tip = Card(radius=16, padding=dp(14), spacing=dp(4))
        tip.add_widget(Txt(paint("TIP OF THE DAY", "cyan", True), size=11))
        tip.add_widget(Txt(core.tip_of_the_day(), size=13, color=SOFT2))
        col.add_widget(tip)

        self.search = Field("Search tools")
        self.search.bind(text=lambda _w, v: self.populate(v))
        col.add_widget(self.search)
        self.sections = GridLayout(cols=1, spacing=dp(14), size_hint_y=None)
        self.sections.bind(minimum_height=self.sections.setter("height"))
        col.add_widget(self.sections)
        self.populate("")
        col.add_widget(Txt("Everything runs on your device. Link, hash, breach and site checks use the internet.",
                           size=12, color=DIM, halign="center"))
        self.add_widget(scroll)

    def paste(self):
        try:
            self.quick.text = (Clipboard.paste() or "").strip()
        except Exception:
            pass

    def populate(self, query):
        q = (query or "").strip().lower()
        self.sections.clear_widgets()
        categories = []
        for tool in TOOLS:
            if tool[4] not in categories and tool[4] != "Settings":
                categories.append(tool[4])
        shown = 0
        for category in categories:
            members = [(i, t) for i, t in enumerate(TOOLS)
                       if t[4] == category and (not q or q in (t[0] + " " + t[1] + " " + t[2] + " " + i18n.tr(t[0]) + " " + i18n.tr(t[1])).lower())]
            if not members:
                continue
            self.sections.add_widget(Txt(i18n.tr(category).upper(), size=12, color=MUTED, bold=True))
            grid = GridLayout(cols=2, spacing=dp(12), size_hint_y=None)
            grid.bind(minimum_height=grid.setter("height"))
            for i, tool in members:
                tile = ToolTile(tool[0], tool[1], tool[3], i)
                tile.bind(on_release=lambda _t, idx=i: self.open_tool(idx))
                grid.add_widget(tile)
                shown += 1
            if len(members) % 2:
                grid.add_widget(Widget(size_hint_y=None, height=dp(138)))
            self.sections.add_widget(grid)
        if not shown:
            self.sections.add_widget(Txt("No tool matches that search.", size=14, color=MUTED))

    def on_pre_enter(self, *args):
        self.hello.text = greeting()
        self.refresh()

    def refresh(self):
        percent, items = core.protection_checklist()
        name, col = ("red", BAD_C) if percent < 25 else ("orange", ORANGE_C) if percent < 50 else \
            ("yellow", WARN_C) if percent < 75 else ("green", GOOD_C)
        if percent >= 90:
            col = ACCENT
        self.ring.set(percent / 100, col,
                      f"[size={int(sp(26))}][b]{percent}[/b][/size][size={int(sp(12))}][color={HEX['grey']}]%[/color][/size]")
        title = ("Just getting started" if percent < 25 else "Making progress" if percent < 50
                 else "Well protected" if percent < 75 else "Almost perfect" if percent < 100 else "Fully protected")
        self.level.text = title
        todo = [hint for ok, _t, hint in items if not ok]
        self.next_step.text = (i18n.tr("Next: ") + i18n.tr(todo[0])) if todo else "Every protection step is done. Keep it up."
        self._items = items

    def show_checklist(self):
        percent, items = core.protection_checklist()
        box = BoxLayout(orientation="vertical", spacing=dp(8), padding=dp(12))
        lines = []
        for ok, title, hint in items:
            lines.append(bullet("green" if ok else "grey", title, True) + ("" if ok else "\n" + paint(hint, "grey")))
        box.add_widget(Txt("\n".join(lines), size=14, line_height=1.5))
        box.add_widget(Txt(paint("This measures setup steps you completed, not a guarantee of safety.", "grey"), size=11))
        popup = Popup(title=i18n.disp("Protection level") + f"  {percent}%", content=box, size_hint=(.92, None),
                      height=dp(100 + 36 * len(items)), separator_color=ACCENT)
        box.add_widget(GradientButton("Close", popup.dismiss, kind="ghost", height=dp(46)))
        popup.open()


class ToolScreen(Screen):
    def __init__(self, tool, index, go_home, **kw):
        super().__init__(**kw)
        paint_background(self)
        name, _desc, long_desc, icon, _cat, builder, self.tool_id = tool
        self.builder, self.pending = builder, None
        root = BoxLayout(orientation="vertical")
        bar = BoxLayout(size_hint_y=None, height=dp(68), padding=(dp(16), dp(12), dp(16), dp(12)), spacing=dp(12))
        back = BackButton()
        back.bind(on_release=lambda *_: go_home())
        bar.add_widget(back)
        bar.add_widget(Icon(icon, px=38, colors=TILE_GRADIENTS[index % len(TILE_GRADIENTS)], pos_hint={"center_y": .5}))
        bar.add_widget(Txt(name, size=20, bold=True, pos_hint={"center_y": .5}))
        root.add_widget(bar)
        scroll, self.page = vertical_scroll((dp(16), dp(4), dp(16), dp(48)))
        self.page.add_widget(Txt(long_desc, size=13, color=MUTED))
        root.add_widget(scroll)
        self.add_widget(root)
        self.built = False

    def on_pre_enter(self, *args):
        core.mark_used(self.tool_id)
        if not self.built:  # build lazily so a broken tool cannot stop the app from starting
            self.built = True
            try:
                self.builder(self.page)
            except Exception as e:
                self.page.add_widget(Txt(paint(f"Tool failed to load: {e}", "red")))
        hook = getattr(self.page, "on_enter", None)
        if hook:
            hook()
        if self.pending is not None:
            text, self.pending = self.pending, None
            api = getattr(self.page, "api", None)
            if api and text:
                Clock.schedule_once(lambda dt: api["scan"](text), 0.1)

    def on_leave(self, *args):
        hook = getattr(self.page, "on_leave", None)
        if hook:
            hook()


class LazyManager(ScreenManager):
    """Creates each tool screen the first time it is opened, so the app starts fast."""

    def __init__(self, make_tool, **kw):
        self.make_tool, self.made = make_tool, set()
        super().__init__(**kw)

    def get_screen(self, name):
        if name.startswith("tool") and name not in self.made:
            self.made.add(name)
            self.add_widget(self.make_tool(int(name[4:]), name))
        return super().get_screen(name)


class GubaApp(App):
    title = "GUBA WhatsApp Guard"

    def make_screens(self, with_login: bool) -> ScreenManager:
        sm = LazyManager(lambda i, n: ToolScreen(TOOLS[i], i, self.go_home, name=n),
                         transition=SlideTransition(duration=0.0))
        if with_login:
            sm.add_widget(LoginScreen(self.after_login, name="login"))
        sm.add_widget(HomeScreen(self.open_tool, self.quick_scan, name="home"))
        sm.transition = self.slide
        return sm

    def apply_preferences(self):
        prefs = core.load_settings()
        i18n.set_lang(prefs.get("lang", "en"))
        apply_theme(prefs.get("theme", "Aurora"))
        try:
            ensure_ar_fonts(self.user_data_dir)  # always register, the language button uses it
            setup_font(i18n.is_ar(), self.user_data_dir)
        except Exception:  # a font problem must never stop the app
            i18n.set_lang("en")
            try:
                setup_font(False)
            except Exception:
                pass

    def build(self):
        global APP
        APP = self
        core.set_data_dir(self.user_data_dir)
        key = core.load_settings().get("vt_key", "")
        if key:
            core.set_vt_key(key)
        request_permissions_on_start()
        self.slide = SlideTransition(duration=0.18)
        self.apply_preferences()
        self.sm = self.make_screens(with_login=True)
        Window.bind(on_keyboard=self.on_key)
        bind_share(self)
        return self.sm

    def restyle(self, lang=None, theme=None):
        """Change language and/or theme, then rebuild every screen and stay on Settings."""
        prefs = core.load_settings()
        if lang:
            prefs["lang"] = lang
        if theme:
            prefs["theme"] = theme
        core.save_settings(prefs)
        self.apply_preferences()
        new = self.make_screens(with_login=False)
        new.transition = SlideTransition(duration=0.0)
        new.current = f"tool{SETTINGS_TOOL}"
        new.transition = self.slide
        Window.remove_widget(self.sm)
        Window.add_widget(new)
        self.sm = new

    def after_login(self):
        self.sm.transition = FadeTransition(duration=0.35)
        self.sm.current = "home"
        Clock.schedule_once(lambda dt: check_shared(self), 0.8)

    def go_home(self):
        self.sm.transition = self.slide
        self.sm.transition.direction = "right"
        self.sm.current = "home"

    def open_tool(self, idx):
        self.sm.transition = self.slide
        self.sm.transition.direction = "left"
        self.sm.current = f"tool{idx}"

    def quick_scan(self, text):
        if not text:
            return
        self.sm.get_screen(f"tool{LINK_TOOL}").pending = text
        self.open_tool(LINK_TOOL)

    def on_key(self, window, key, *args):
        if key == 27:  # Android back button
            if wa_web_back():
                return True
            if self.sm.current.startswith("tool"):
                self.go_home()
                return True
        return False


if __name__ == "__main__":
    GubaApp().run()
