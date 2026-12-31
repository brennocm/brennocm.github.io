# brennocm.github.io

Source of [brennocm.com](https://brennocm.com) (served by GitHub Pages from this repository): articles, certification reviews, projects and a few browser tools on information security. Every page exists in Portuguese and English.

The site is static HTML, CSS and JavaScript with no build step and no framework, published by GitHub Pages from the `main` branch.

## Contents

| Path | What it is |
| --- | --- |
| `index.html`, `index-pt.html` | Home page with the article list |
| `articles/pt-br/`, `articles/en-us/` | 15 articles, 6 certification reviews (eJPT, CAP, CBP, CNSP, Security+, CCSP-AWS), 42 CTF write-ups and career guides |
| `projects.html`, `projects-pt.html` | Projects, each with a summary, screenshot and links |
| `about-me.html`, `about-me-pt.html` | About and résumé |
| `disclosures.html`, `disclosures-pt.html` | CVEs I reported, grouped by project, with CVSS 4.0 (3.1 for Velociraptor) from the CVE records |
| `cve/` | One page per CVE: cause, impact and fix |
| `tools/` | Browser tools that process everything locally |
| `assets/`, `img/` | Styles, scripts and images |
| `sitemap.xml`, `robots.txt` | For search engines |

English is the default language: `page.html` is in English and `page-pt.html` in Portuguese. The old `page-en.html` addresses only redirect. A new page needs its own title, description, canonical and `hreflang` tags (copy them from a similar page) and an entry in `sitemap.xml`.

### Tools

| Tool | What it does |
| --- | --- |
| BaseMetric | CVSS v3.1 score calculator |
| IntelQuery | Builds advanced Google dorks for OSINT |
| JWT Sentinel | Decodes and analyzes JWTs without sending them anywhere |
| PicInfo | Reads image metadata (EXIF) in the browser |
| SafeCheck | Estimates password strength and entropy in the browser |

## Run locally

```bash
git clone https://github.com/brennocm/brennocm.github.io.git
cd brennocm.github.io
python3 -m http.server 8000
```

Then open `http://localhost:8000`.

## License

No license is granted: the articles and images are © brennocm. Ask before republishing them.
