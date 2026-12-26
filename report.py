"""Write the scan as one self-contained web page with a table to sort and search."""

from html import escape

PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Network scan: {targets}</title>
<style>
:root {{ color-scheme: light dark; --line: light-dark(#d5dae1, #3a414c);
  --soft: light-dark(#f3f5f8, #21262e); --muted: light-dark(#59636f, #a3adba);
  --warn: light-dark(#a33b00, #ffb37a); }}
body {{ font: 15px/1.5 system-ui, sans-serif; margin: 0 auto; max-width: 1500px;
  padding: 24px; background: light-dark(#fff, #171b21); color: light-dark(#1b2129, #e6eaf0); }}
h1 {{ font-size: 24px; margin: 0; }}
h2 {{ font-size: 17px; margin: 24px 0 4px; }}
p {{ color: var(--muted); margin: 4px 0; }}
ul {{ margin: 0; padding-left: 20px; }}
.warnings li {{ color: var(--warn); }}
input {{ font: inherit; margin: 24px 0 12px; padding: 8px 12px; width: 320px; max-width: 100%;
  box-sizing: border-box; border: 1px solid var(--line); border-radius: 6px;
  background: transparent; color: inherit; }}
.scroll {{ overflow-x: auto; }}
table {{ border-collapse: collapse; width: 100%; }}
th, td {{ text-align: left; vertical-align: top; padding: 8px 12px;
  border-bottom: 1px solid var(--line); }}
th {{ background: var(--soft); white-space: nowrap; }}
th button {{ font: inherit; font-weight: 600; background: none; border: 0; padding: 0;
  color: inherit; cursor: pointer; }}
th[aria-sort=ascending] button::after {{ content: " \\2191"; }}
th[aria-sort=descending] button::after {{ content: " \\2193"; }}
td:nth-child(1), td:nth-child(3) {{ font-variant-numeric: tabular-nums; white-space: nowrap; }}
</style>
</head>
<body>
<h1>Network scan</h1>
<p>{targets} &middot; {scanned_at} &middot; {count} live hosts</p>
{lists}
<input id="search" type="search" placeholder="Search devices" aria-label="Search devices">
<div class="scroll"><table>
<thead><tr>{headings}</tr></thead>
<tbody>
{rows}
</tbody>
</table></div>
<script>
const body = document.querySelector("tbody");
const headings = [...document.querySelectorAll("th")];
document.getElementById("search").addEventListener("input", event => {{
  const words = event.target.value.toLowerCase().split(/\\s+/);
  for (const row of body.rows)
    row.hidden = !words.every(word => row.textContent.toLowerCase().includes(word));
}});
headings.forEach((heading, column) => heading.firstChild.addEventListener("click", () => {{
  const down = heading.getAttribute("aria-sort") === "ascending";
  headings.forEach(other => other.removeAttribute("aria-sort"));
  heading.setAttribute("aria-sort", down ? "descending" : "ascending");
  const key = row => row.cells[column].dataset.sort ?? row.cells[column].textContent;
  const rows = [...body.rows].sort((a, b) =>
    key(a).localeCompare(key(b), undefined, {{ numeric: true }}));
  body.append(...(down ? rows.reverse() : rows));
}}));
</script>
</body>
</html>
"""

CONFIDENCE_ORDER = {"none": 0, "low": 1, "medium": 2, "high": 3}


def bullet_list(title, items, css_class):
    if not items:
        return ""
    lines = "".join(f"<li>{escape(item)}</li>" for item in items)
    return f'<h2>{title}</h2><ul class="{css_class}">{lines}</ul>'


def cell(text):
    order = CONFIDENCE_ORDER.get(text)
    return f"<td>{escape(text)}</td>" if order is None \
        else f'<td data-sort="{order}">{escape(text)}</td>'


def build(headings, rows, targets, scanned_at, changes, warnings):
    return PAGE.format(
        targets=escape(", ".join(targets)), scanned_at=escape(scanned_at), count=len(rows),
        lists=bullet_list("Changes since the last scan", changes, "changes")
        + bullet_list("Warnings", warnings, "warnings"),
        headings="".join(f'<th scope="col"><button type="button">{escape(h)}</button></th>'
                         for h in headings),
        rows="\n".join("<tr>" + "".join(map(cell, row)) + "</tr>" for row in rows))
