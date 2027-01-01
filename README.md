# Site Audit Kit

Ask Claude Code to audit your website, and get a list of what is wrong, the proof for each problem and how to fix it, with rules that keep Claude away from the things it shouldn't touch.

<picture>
  <source media="(prefers-color-scheme: dark) and (max-width: 600px)" srcset="docs/images/report-dark-narrow.png">
  <source media="(max-width: 600px)" srcset="docs/images/report-light-narrow.png">
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/report-dark.png">
  <img alt="The top of an audit report for example.com. A table lists four confirmed findings: the same page answers on four addresses, no canonical tag, no meta description and no H1, no robots.txt and no sitemap. Below it, the first finding shows its evidence, how it was measured, the impact and the fix." src="docs/images/report-light.png" width="100%">
</picture>

<sub>A real run on example.com. [The whole report is here](docs/example-report.md).</sub>

## Install

You need [Claude Code](https://claude.com/claude-code) and Python 3.9 or newer. In Claude Code:

```
/plugin marketplace add SameerKhan/site-audit-kit
```

```
/plugin install site-audit-kit@site-audit-kit
```

Then say it in your own words:

```
Audit my website
```

The first time, Claude asks for your site's address and writes a small settings file with you. Until you have done that, the tools refuse to open anything.

## Why does an SEO audit need guard rails?

Because of what we hand over. An audit opens pages it did not write, follows redirects it did not choose, reads a database that also holds your customers, and leaves exports full of links lying around (password reset links too, they love to hide in analytics exports). One wrong step and the audit itself becomes the problem you have to report!

You can tell a model "please be careful", and most days it will be. I wanted something that also works on the other days, so the rules are in the tools and not only in the prompt.

See it for yourself. This runs offline on made-up data and never reads your settings:

```bash
git clone https://github.com/SameerKhan/site-audit-kit && cd site-audit-kit
python3 scripts/demo.py
```

```text
What if Claude tries to open
  a cloud server's secret address  refused  (address_not_allowed)
  your own router                  refused  (address_not_allowed)
  a site that is not yours         refused  (host_not_allowed)
  a subdomain you retired          refused  (host_forbidden)

What if it asks the WordPress database to
  read published pages             allowed
  read customer e-mails            refused
  delete a post                    refused
  slip in a second statement       refused

A crawl export, before and after
  https://www.shop.example/reset?token=made-up-token&page=2
    -> https://www.shop.example/reset?token=REDACTED&page=2
  https://www.shop.example/thanks?email=ana%40shop.example
    -> https://www.shop.example/thanks?email=REDACTED
```

## What happens in an audit

```mermaid
flowchart TD
  A[Pin the run: which site, which tools, which old report] --> B[Test the problems from last time again]
  B --> C[Open pages, only on hosts you listed]
  C --> D[Crawl with Screaming Frog, if you have it]
  D --> E[Read WordPress, read-only, if you want]
  E --> F[Remove tokens and e-mails from every export]
  F --> G[Write the report, each finding measured twice]
```

The second audit is where it gets useful, because it starts with your last reviewed report and tells you what is fixed, what is still open and what came back.

It only measures. It does not change your site, your database or your DNS unless you ask for that separately.

## What do you need for each part?

| For | You need |
|---|---|
| Checking pages, tags, redirects and speed | only Python |
| Crawling the whole site | [Screaming Frog](https://www.screamingfrog.co.uk/seo-spider/) with its MCP server on |
| Reading WordPress | a database user that can only read, and your own Python driver |

<details>
<summary><strong>Install without the plugin</strong></summary>

<br>

One line, if you have Node 22.20 or newer:

```bash
npx skills add SameerKhan/site-audit-kit -g -a claude-code
```

Or by hand:

```bash
git clone https://github.com/SameerKhan/site-audit-kit
mkdir -p ~/.claude/skills
cp -R site-audit-kit/plugins/site-audit-kit/skills/site-audit ~/.claude/skills/
```

</details>

<details>
<summary><strong>Write the settings file yourself</strong></summary>

<br>

```bash
# plugin install:
SKILL_DIR=$(ls -d ~/.claude/plugins/cache/site-audit-kit/site-audit-kit/*/skills/site-audit | tail -n 1)
# or, if you copied the skill:
# SKILL_DIR=~/.claude/skills/site-audit

mkdir -p ~/.config/site-audit-kit
cp "$SKILL_DIR/config.example.json" ~/.config/site-audit-kit/config.json
chmod 600 ~/.config/site-audit-kit/config.json
```

Replace every `your-site.example` in it with your own address, then check it:

```bash
python3 "$SKILL_DIR/scripts/audit_config.py"
```

It prints your settings, or tells you what is wrong with them. Every key is in the [reference](docs/reference.md#config-reference).

</details>

<details>
<summary><strong>The tools, one line each</strong></summary>

<br>

- `safe_fetch.py` opens a page, and only on a host you allowed.
- `sql_guard.py` lets a small set of read-only WordPress queries through and refuses the rest.
- `sf_supervise.py` starts one Screaming Frog crawl, watches your site's health and stops it on time.
- `redact_exports.py` takes tokens, passwords, sessions and e-mail addresses out of exports.
- `run_manifest.py` writes down what a run depends on, before it starts.
- `sfcall.sh`, `bound.sh` and `audit_config.py` are helpers for the others.

What each one promises, with all the exit codes, is in the [reference](docs/reference.md).

</details>

## Know the limits

- It is for your own sites. Please don't point it at somebody else's.
- The SQL filter is a second lock. The first one is a database user that can only read, so create that.
- Screaming Frog keeps its own copy of each crawl, tokens included, and the kit can't delete it. Delete it in the app when you are done.
- It finds and proves problems. Which one to fix first is still your call.

The kit is standard Python with nothing to install, more than 500 tests that never touch the internet, and a [changelog](CHANGELOG.md). [All my Claude Code skills](https://www.sameerahmedkhan.com/claude-code-skills/) are on one page. MIT licensed, so take it and change it!
