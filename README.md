# Pulse

Know when your site is down. Uptime monitoring with alerts and a status page in **one PHP file**, by [NXG Codes](https://nxgcodes.com).

![Pulse showing monitors and one outage](docs/main.png)

PHP 7.4 or newer with curl. No database or Composer.

## Install

1. Open `pulse.php`, set the password near the top and, for alerts, `ALERT_EMAIL`.
2. Upload it, open it over HTTPS and add your sites.
3. Add the cron job Pulse shows you, every five minutes. Checks do not run by themselves.

Run Pulse on a different server from the sites it watches, or it goes down with them.

## What it does

- Checks web pages and TCP ports, such as a mail server
- Optional text that the page must contain
- Email and webhook alerts when something goes down and comes back
- Warns two weeks before an HTTPS certificate runs out
- 90 days of history and past outages
- A public status page with recent outages, which never shows your addresses. Mark each site Public or Private, or switch the whole page off. When it is on, visitors see it at the main address and you sign in at `pulse.php?login`

A site is marked down after two failed checks in a row. Email uses PHP `mail()`, so test that your server can send it.

On nginx, block `/pulse-data/`.

## Test

```sh
python3 tests/test.py
```

## Licence and disclaimer

MIT, see [LICENSE](LICENSE). Provided as is, without warranty. You use it at your own risk and are responsible for how you use it: read the [disclaimer](DISCLAIMER.md).
