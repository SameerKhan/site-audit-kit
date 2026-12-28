# Site audit: example.com, 28 December 2026

A real run of the kit on `example.com`, the address the internet keeps free for examples. It is
one small page, so this is a small report. Yours will be longer, sorry!

| | Finding | State | What to do |
|---|---|---|---|
| F1 | The same page answers on four addresses | **CONFIRMED** | Pick one and redirect the other three |
| F2 | No canonical tag | **CONFIRMED** | Add one that names the address you picked |
| F3 | No meta description and no H1 | **CONFIRMED** | Write both |
| F4 | No robots.txt and no sitemap | **CONFIRMED** | Add them if you want more than one page found |

## Findings

### F1. The same page answers on four addresses

**CONFIRMED**

- **Evidence:** `http://example.com/`, `https://example.com/`, `http://www.example.com/` and
  `https://www.example.com/` all answer 200 with the same 577 bytes, and none of them redirects.
- **Measured with:** `safe_fetch.py`, then `curl` and a checksum of the four pages.
- **Impact:** links to the site are split between four addresses, and a search engine has to
  guess which one is the real one. Two of them are not encrypted.
- **Fix:** answer 301 to `https://example.com/` from the other three.

### F2. No canonical tag

**CONFIRMED**

- **Evidence:** the word "canonical" is not in the page or in its response headers.
- **Measured with:** the page body from `safe_fetch.py --body`, then a text search in the `curl`
  copy.
- **Impact:** with F1 open, nothing on the page settles which address counts.
- **Fix:** `<link rel="canonical" href="https://example.com/">` in the head.

### F3. No meta description and no H1

**CONFIRMED**

- **Evidence:** the head has a title ("Example Domain"), a viewport tag and an icon. The body is
  one paragraph and a script.
- **Measured with:** the same two copies of the page.
- **Impact:** search engines write the description themselves, from the paragraph.
- **Fix:** one sentence for the description, and an H1 that says what the page is.

### F4. No robots.txt and no sitemap

**CONFIRMED**

- **Evidence:** `/robots.txt` and `/sitemap.xml` both answer 404.
- **Measured with:** `safe_fetch.py`, then `curl`.
- **Impact:** none for a site with one page. On a bigger site, new pages are found later.
- **Fix:** add both when there is a second page.

## Checked and fine

- A page that does not exist answers a real 404, not a 200.
- The page came back in 0.1 seconds.

## Could not be measured

- **Crawl:** Screaming Frog was not running, so there is no list of all the pages.
- **Database:** none was configured.
- **Last audit:** this was the first run, so there was nothing to test again.
