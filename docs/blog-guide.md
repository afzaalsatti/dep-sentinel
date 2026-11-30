# Blog guide

How to write posts for the DepSentinel blog (`site/blog/`) so they look the same, stay accurate, and rank in search.

The blog has two kinds of pages:

- **Incident posts** (`YYYY-MM-short-keyword-slug.html`): one supply-chain attack or exploited vulnerability each.
- **The evergreen guide** (`how-to-check-for-malicious-packages.html`): "how do I check if I'm affected?" for every
  ecosystem. Every incident post links to it, and it lists recent incidents. Keep it up to date; it's the page most
  likely to rank long-term.

## Adding a post

1. Copy [`blog-post-template.html`](blog-post-template.html) to `site/blog/YYYY-MM-short-keyword-slug.html`
   (incident month, then 3–6 keywords people would search, e.g. `2026-08-chaindrop-npm-worm-keyv`).
2. Replace every placeholder: `<title>`, meta description, canonical and `og:url`, `og:title`/`og:description`,
   the JSON-LD block, H1, dates and body.
3. Add the post at the top of the list in `site/blog/index.html` (same card markup as the others).
4. Add an `<item>` to `site/blog/feed.xml` and a `<url>` to `site/sitemap.xml`.
5. Add it to "Recent incidents" in the guide, and to the "Related" list of 1–2 older posts on the same topic.
6. Serve `site/` locally (`python3 -m http.server 8765 --directory site`) and check the page on a phone-width window.

No build step: pages are plain HTML with `blog.css`. Don't add JavaScript, trackers or third-party fonts; the site
promises visitors that it makes no third-party requests.

## Page structure (same order in every post)

| Section | What goes in it |
|---|---|
| H1 + meta line | Readable headline. Meta line: `Incident: Month YYYY`, publish date, 2–4 tags (ecosystem, attack type). |
| Lede | 2–3 sentences: date, exact package/CVE names, why it matters. Main keyword in the first sentence. |
| What happened | Facts: dates, package names and versions, counts, who reported it. |
| How it worked | Bullets: how it ran (install script, import, CI), what it stole or did, how it spread or hid. |
| What to do | Numbered steps for people who installed it. |
| Lessons (optional) | 2–3 bullets that apply beyond this incident. |
| Where DepSentinel fits | Grey box. See "Honesty rules" below. |
| Am I affected? | One sentence and copy-paste commands with the real package names, then the link to the guide. |
| Sources | Primary sources first (advisory, maintainer postmortem, registry), then research write-ups. |
| Related | 2–3 posts on the same ecosystem or attack type. |
| End box | The standard install call to action (keep the template text). |

Style: short sentences, plain words, explain jargon the first time (OIDC, provenance, KEV). Package names, versions,
files and commands go in `<code>`. British or American spelling is fine, but be consistent within a post.

## SEO checklist

Search traffic for an incident spikes in the first days, and people search for **exact names**: the package, the
CVE, the campaign name, plus words like "malware", "compromised", "npm", "how to check". Write for those searches.

- **`<title>`**: keyword first, at most 60 characters. Pattern:
  `<Campaign or package> <ecosystem> <attack type> Explained` or `CVE-YYYY-NNNNN: <Library> <flaw> Exploited`.
  The H1 can be longer and more readable.
- **Meta description**: at most 160 characters. What happened, who's affected, and "how to check".
- **Slug**: `YYYY-MM-` plus the keywords from the title. Never change a slug after publishing.
- **Exact names in the text**: package names, versions, CVE and GHSA ids, campaign names (and their aliases, e.g.
  "Shai-Hulud" and "Mini Shai-Hulud"). These are what people paste into search.
- **"Am I affected?" commands**: real, copy-paste commands. This is the most useful part of the page for readers, and
  pages that answer the question directly tend to be the ones that rank and get linked.
- **Internal links**: link to the guide, to 2–3 related posts, and from older related posts back to the new one.
- **Publish fast, then update**: a short, accurate post on day one beats a long one a week later. When new facts
  arrive, update the post and its `dateModified` (JSON-LD) and the sitemap `lastmod`.
- **Structured data**: keep the `BlogPosting` and `BreadcrumbList` JSON-LD from the template; it must stay valid JSON.
- **Share it**: post the link where people discuss the incident (Reddit, Hacker News, Mastodon, the GitHub issue)
  only when it adds something, such as the check commands. Links from those places do more for ranking than any tag.

Don't: repeat keywords unnaturally, add hidden text, copy other articles, or publish a post about an incident you
haven't checked against a primary source. Search engines penalise thin or copied pages, and an inaccurate security
post damages trust in the extension.

## Honesty rules

- **Every fact needs a source** in the Sources list. When sources disagree (counts, attribution, CVSS), say so.
- **Don't quote long passages.** Summarise in your own words; quote at most a short phrase.
- **"Where DepSentinel fits" only describes what the code does today.** Name the signal and check it in
  `src/core/supplyChain.ts`, `src/core/scanner.ts` or `src/core/priority.ts`:
  - `known-malicious`: the version is in OSV / OpenSSF malicious-packages (`MAL-*`) or a GHSA malware advisory.
  - `install-script-added` (5): new `preinstall`/`postinstall` vs. the previous version. Enough for SUSPICIOUS on its own.
  - `untrusted-registry` (5), `provenance-dropped` (5): also enough on their own.
  - `fresh-release` (4 under 24 h, 3 under 72 h), `typosquat` (4, one edit from a popular name), `new-package` (3),
    `publisher-changed` (3), `git-source`/`url-source` (3), `dormant-revival` (2): these add up; the default
    SUSPICIOUS threshold is 5.
  - CVEs in CISA KEV are marked 🔥 Exploited and go to "Fix now"; EPSS ≥ 10% raises priority one step.
- **Say what it would not have caught.** Readers trust the rest of the post more when it admits limits.
- **No made-up numbers**: no invented download counts, victims or ratings.
