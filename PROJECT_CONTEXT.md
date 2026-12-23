# PROJECT_CONTEXT.md — Stefan Hangiu Cyber Portfolio

## Purpose
Personal presentation site for **Stefan Hangiu**, 10th grade student (Math-Computer Science),
passionate about cybersecurity, ethical hacking, CTF, AI, and Linux (Arch).
Hosted on GitHub Pages (static: HTML + JS + JSON, no backend).

Owner communicates in Romanian; **all site text, code and comments are in English**.

---

## File structure

```
cyber-profile/
├── index.html              # The entire site (HTML + CSS + JS)
├── competitions.json       # Source of truth for competitions, stats and timeline
├── PROJECT_CONTEXT.md      # This file (rules for regenerating the pages)
└── (other files: pcap tools, notes — unrelated to the site)
```

`competitions.json` must be in the **same folder** as `index.html` (loaded with `fetch('competitions.json')`).

---

## How the site works

- Single HTML file with 3 simulated pages (JS-driven): `home`, `competitions`, `profile`.
- `competitions.json` is loaded once at startup; `renderCompetitions(comps)` and `renderTimeline(comps)` are called with the loaded array.
- Personal data (name, handle, tagline, about, skills, tools, links) lives in the `CONFIG` object in the `<script>` block of `index.html`. `CONFIG` has **no timeline** anymore.
- Responsive (media queries); hamburger menu below 768px.
- If loading fails, the competitions grid shows an error. If opened via `file://` the message tells to run a local server.

---

## competitions.json schema

Array of objects. Keep the array sorted by `date`, **descending** (newest first); the renderer also sorts by `date` descending.

| Field                | Type              | Used for |
|----------------------|-------------------|----------|
| `name`               | string            | Card title; timeline title |
| `prise`              | string            | Prize. Always present, `""` if none. Not displayed currently |
| `medal`              | string            | `"Gold"` / `"Silver"` / `"Bronze"` or `""`. Counted in Medals stat |
| `date`               | string YYYY-MM-DD | Sorting; card date |
| `duration`           | string            | Card subtitle; timeline date text |
| `organizer`          | string            | Card organizer line |
| `position`           | number            | Rank badge (`#N`), Top 10 stat, badge color |
| `category`           | string (optional) | Label under the rank. Absent → `highschool` |
| `total_participants` | number            | Card participants |
| `competition_filter` | string            | Filter key (see below) |
| `is_final`           | boolean           | Total Finals stat |
| `timeline`           | string (optional) | If present, the entry appears in the Profile timeline; value = description |
| `__comments`         | string            | Private notes, never displayed |

Rules when adding an entry: include **all** fields above (`prise` and `medal` as `""` when empty); `category` and `timeline` only when applicable; insert at the position that keeps `date` descending.

---

## Generation rules (derive pages from the JSON)

### Competitions page
1. **Sorting:** all lists sorted by `date` descending.
2. **Stats bar ("Sumar Competitii")** — always computed from the full unfiltered list, exactly 4 cards in this order:
   - **Total Competitions** = number of entries
   - **Total Finals** = entries with `is_final === true`
   - **Top 10** = entries with `position <= 10`
   - **Medals** = entries with non-empty `medal`
   Stat labels use a light, near-white color (`#e8f1ee`) for readability; values stay green.
3. **Filter buttons** (fixed, not derived from data): `ALL`, `UNR` (`unr`), `RoCSC` (`rocsc`), `OSC` (`osc`), `Algolymp` (`algolymp`), `Other` (`other`). A new `competition_filter` value requires a new button in `FILTER_LABELS`.
4. **Card:**
   - Rank badge: `#<position>`; the label below it is `category` in **UPPERCASE** if present, otherwise **`HIGHSCHOOL`** (never the word "overall").
   - Title `name` followed by a small medal emoji (🥇/🥈/🥉) when `medal` is set (so do **not** write "Silver Medal" in `name`), organizer as `// <organizer>`, `Participants: <total_participants>`.
   - Right side: formatted `date` (e.g. `5 Dec 2026`) and `duration` (dimmed) if present.
5. **Badge color by `position`:** 1–5 `gold` (#ffd600), 6–10 `silver` (#b0bec5), 11–15 `bronze` (#ff9100), 16+ `other` (cyan).
6. Home page shows the total number of competitions (`comp-count-display`) = Total Competitions.

### Profile page — Timeline
- Built **only** from entries that have a `timeline` field.
- Sorted by `date` descending.
- Each item: date line = `duration`; title = `name` + medal emoji if `medal` is set; description = `timeline`.

### Profile page — Skills / Tools
- Skills: Web Exploitation, Reverse Engineering, Forensics, Cryptography, Binary Exploitation, OSINT, Network Analysis, Arch Linux, Steganography, AI, Pwn. (Use "AI", not "AI/ML".)
- Tools: Burp Suite, Ghidra, Wireshark, Nmap, Python, GDB, Volatility, CyberChef, Docker, John the Ripper.

### Home page terminal
- OS is **Arch**: prompt is `stefan@arch:~$`, terminal title `stefan@arch:~`. Never "kali".
- `CLASS="10th Grade — Math-Computer Science"` (English, current grade 10; update when the grade changes).
- About text mentions Linux (Arch) and the 10th grade.

---

## Design

- Dark cyber / terminal green theme.
- Fonts: Orbitron (display), Share Tech Mono (mono), Rajdhani (body).
- Colors: `#00ff88` green, `#00e5ff` cyan, `#ff3d5a` red, `#ffd600` gold.
- Matrix rain canvas background; animated cyber shield SVG on profile.

---

## Local development

```bash
python -m http.server 8080
# Open http://localhost:8080
```

`fetch()` does NOT work on `file://` — always use a local server. After editing, hard-reload (Ctrl+F5) to avoid cached JSON.

## Deploy (GitHub Pages)

Push all files to a GitHub repo, then Settings → Pages → Source: main branch, `/ (root)`.
External resources (Google Fonts) need internet access.

---

## Session history

| Session | Changes |
|---------|---------|
| #1 | Initial build; async JSON fetch; shield SVG avatar. |
| #3 | JSON schema cleanup (`position`, `total_participants`, `is_final`, `__comments`). |
| #4 | Fixed "Could not load competitions data" (cause: opened via `file://`; error message now explains it). Stats bar changed to 4 cards (Total Competitions / Total Finals / Top 10 / Medals), lighter labels. Added `prise`, `medal` (all entries), `category`, `timeline` fields. Rank label = `category` or `HIGHSCHOOL`, uppercase. JSON sorted by `date` desc. Added `Algolymp` filter. Timeline now generated from JSON `timeline` field. Skills: added Pwn, "AI/ML"→"AI", "Arch Linux". Kali → Arch everywhere. Class → "10th Grade — Math-Computer Science". |
