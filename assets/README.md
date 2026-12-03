# Embedded assets

Everything here is compiled into the binary (`src/web/assets.rs`) and served under `/assets/`.

- `htmx.min.js`: htmx **2.0.11**, downloaded unchanged from
  `https://unpkg.com/htmx.org@2.0.11/dist/htmx.min.js` (52182 bytes).
  License: Zero-Clause BSD (0BSD), see the LICENSE file in the htmx repository
  (bigskysoftware/htmx). To upgrade, download the new exact version and update this
  file and the htmx version in `docs/architecture.md`.
- `pingwin.js`: sends the CSRF token with htmx requests.
- `pingwin.css`: all styles in one file (light and dark via `prefers-color-scheme`):
  base styles first, then the dashboard part (state colours, cards, the SVG chart
  styles, tables, forms).
- `logo.svg`: the penguin logo, used as the SVG favicon. The header and login page inline
  the same shapes and style them from `pingwin.css`.
- `favicon-32.png`: 32 px render of `logo.svg` (light colours), the fallback favicon, also
  served at `/favicon.ico`.
