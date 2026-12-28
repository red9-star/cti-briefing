# Threat intelligence desk

A static website that opens with a daily briefing for financial services in Europe, then shows exploited software vulnerabilities, security news, and the threat groups and techniques relevant to a sector and region.

- `site/index.html`: the website
- `build_data.py`: collects the data into `site/data.json`
- `.github/workflows/update-site.yml`: rebuilds and publishes the site every day and after each push

## Run it on your computer

Needs Python 3.9 or newer.

    python3 build_data.py
    python3 -m http.server -d site

Then open http://localhost:8000.

## Publish it

In the repository settings, open **Pages** and set the source to **GitHub Actions**. Then run **Update website** from the Actions tab.

GitHub pauses scheduled runs in a public repository after 60 days without activity. Turn the workflow back on from the Actions tab if that happens.

## Sources

- CISA Known Exploited Vulnerabilities catalog
- MITRE ATT&CK. © 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.
- EPSS scores from FIRST
- Headlines and links from The Hacker News, BleepingComputer, CERT-EU and CERT-Bund

Sector and region matches come from words in MITRE's group descriptions. They are a starting point, not proof of targeting.

The Hanken Grotesk font is used under the SIL Open Font License, in `site/hanken-LICENSE.txt`.
