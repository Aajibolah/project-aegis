#!/usr/bin/env python3
"""Builds index.html, a self contained viewer for the slide deck.

The slide files in slides/ are the deck's source, exported from the course
"How Project Aegis works". Run this again after editing any of them:

    python3 docs/planning/slides/build-viewer.py
"""
import html
import json
import pathlib

here = pathlib.Path(__file__).resolve().parent
deck = json.loads((here / "deck.json").read_text())
css = (here / "deck.css").read_text()
slides = [(here / "slides" / f"{name}.html").read_text() for name in deck["order"]]
fonts = "\n".join(
    f'<link rel="stylesheet" href="{html.escape(face["href"])}">'
    for face in deck.get("faces", {}).values()
)
templates = "\n".join(f"<template>{s}</template>" for s in slides)

page = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(deck["title"])}</title>
{fonts}
<style>
{css}
html, body {{ margin: 0; height: 100%; background: #111; color: #ddd; font-family: Inter, Arial, sans-serif; }}
#stage {{ position: relative; width: 100vw; height: calc(100vh - 140px); overflow: hidden; }}
#frame {{ position: absolute; left: 50%; top: 50%; width: 1920px; height: 1080px; transform-origin: center; }}
#frame > section {{ width: 1920px; height: 1080px; position: relative; }}
#frame aside {{ display: none; }}
#bar {{ height: 140px; box-sizing: border-box; padding: 12px 24px; display: flex; gap: 24px; align-items: flex-start; }}
#bar button {{ font-size: 16px; padding: 6px 14px; }}
#notes {{ flex: 1; font-size: 15px; line-height: 1.4; max-height: 116px; overflow: auto; }}
#count {{ min-width: 64px; padding-top: 6px; }}
</style>
</head>
<body>
<div id="stage"><div id="frame"></div></div>
<div id="bar">
  <button id="prev" aria-label="Previous slide">Back</button>
  <button id="next" aria-label="Next slide">Next</button>
  <span id="count"></span>
  <div id="notes"></div>
</div>
{templates}
<script>
const slides = [...document.querySelectorAll('template')];
const frame = document.getElementById('frame');
let at = Math.max(0, Math.min(slides.length - 1, (parseInt(location.hash.slice(1), 10) || 1) - 1));
function fit() {{
  const stage = document.getElementById('stage');
  const k = Math.min(stage.clientWidth / 1920, stage.clientHeight / 1080);
  frame.style.transform = `translate(-50%, -50%) scale(${{k}})`;
}}
function show(i) {{
  at = Math.max(0, Math.min(slides.length - 1, i));
  frame.replaceChildren(slides[at].content.cloneNode(true));
  const aside = frame.querySelector('aside');
  document.getElementById('notes').textContent = aside ? aside.textContent : '';
  document.getElementById('count').textContent = `${{at + 1}} / ${{slides.length}}`;
  history.replaceState(null, '', '#' + (at + 1));
}}
document.getElementById('prev').onclick = () => show(at - 1);
document.getElementById('next').onclick = () => show(at + 1);
addEventListener('keydown', e => {{
  if (['ArrowRight', 'PageDown', ' '].includes(e.key)) show(at + 1);
  if (['ArrowLeft', 'PageUp'].includes(e.key)) show(at - 1);
}});
addEventListener('resize', fit);
fit();
show(at);
</script>
</body>
</html>
"""
(here / "index.html").write_text(page)
print(f"wrote {here / 'index.html'} with {len(slides)} slides")
