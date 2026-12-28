# Site Audit Kit

Ask Claude Code to audit your own website for technical SEO, and get a findings file with the
evidence and the fix for each problem. The skill fetches pages only from hosts you list, reads a
WordPress database only through a read-only filter, runs Screaming Frog under a time limit, and
removes tokens and e-mail addresses from every export before anything reads it.

```
/plugin marketplace add SameerKhan/site-audit-kit
/plugin install site-audit-kit@site-audit-kit
```

Then say "audit my website". It asks for your site's address and writes the config with you.
The full story is in the [repository README](https://github.com/SameerKhan/site-audit-kit#readme),
and every setting is in the
[reference](https://github.com/SameerKhan/site-audit-kit/blob/main/docs/reference.md).
