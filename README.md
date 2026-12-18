# ARACHNID: CTF Security Operations Center

A live monitoring dashboard for a CTF event running on [CTFd](https://ctfd.io). It watches web traffic and CTFd's own logs and shows, in real time, who is playing, what they are doing, and what looks suspicious.

It is a static web page (plain HTML, CSS and JavaScript, no build step) that reads from a [Loki](https://grafana.com/oss/loki/) log database through an nginx proxy.

## Why do I need this if I already have CTFd?

You don't need it to **run** a CTF. CTFd already handles challenges, teams, flag checking and the scoreboard. This dashboard answers a different question: **what is actually happening on the platform while the event runs?**

CTFd tells you the *results*: who solved what and who is winning. It doesn't show you the *traffic* behind them. This dashboard covers that gap.

| You want to know... | CTFd alone | With ARACHNID |
|---|---|---|
| Who is winning, who solved what | Yes | Yes (not its job) |
| Is someone scanning or attacking the CTF platform itself (sqlmap, nikto, gobuster, `/.env`, `/wp-admin` probes)? | No, this happens at the web-server level | Yes, flagged as incidents |
| Brute-force login attempts and bursts of 404 probes | Not in one place | Yes, charted live |
| Which player is behind which IP, and who is sharing an IP | Partly, in admin pages | Yes, built from logins and click tracking |
| What a player is doing right now (page, last click, last activity) | No | Yes, live |
| Two players submitting the same flag, or solving a hard challenge suspiciously fast | You would have to compare submissions by hand | Yes, flagged as cheat-watch alerts |
| Is the site healthy or struggling under load during the event? | Not really | Yes, traffic and error rates live |

In short: CTFd is the **game**, and ARACHNID is the **control room**. If you run a small, casual event for friends, CTFd alone is fine. If you run a real event with prizes, a few dozen or more players, or players you can't all watch yourself, this is what lets one organizer keep an eye on everything.

It also works as a **teaching tool**. It is built like a small SOC (Security Operations Center), so you can show juniors what defenders see when someone attacks a web app. That fits the aim of this project: guidance for beginners.

## What it shows

- Request and traffic statistics, charts and top lists
- Players: who they are, which IPs they use, last activity, clicks and logins
- Incidents: failed logins, scanner and tool hits (sqlmap, nikto, gobuster and similar), 404 probes
- Flag submissions feed, with flag-sharing and rapid-solve (cheat) detection
- JSON export of the current view

## How it fits together

```
 players ---> nginx ---> CTFd
                |  \--- injects track.js into every CTFd page (clicks + heartbeat -> /track)
                v
        access.log (+ CTFd logs/*.log)
                |
             promtail ---> Loki <--- nginx /soc-api/ <--- dashboard (/soc/)
```

1. nginx logs every request in a fixed format and injects `track.js` into CTFd pages.
2. A log shipper (promtail) sends nginx's access log and CTFd's `logins.log` and `submissions.log` to Loki.
3. The dashboard runs LogQL queries against `/soc-api/`, which nginx proxies to Loki read-only.

## Files

| File | What it is |
|---|---|
| `index.html`, `style.css`, `app.js` | The dashboard |
| `track.js` | Telemetry script injected into CTFd pages (see privacy notice) |
| `deploy/nginx-soc.conf` | The nginx pieces: log format, `/track`, script injection, private SOC server |
| `deploy/docker-compose.soc.yml` | Compose override that mounts the dashboard and publishes port 8081 on loopback only |
| `deploy/promtail-config.example.yml` | Example log-shipping config with the labels the dashboard expects |

## Setup (outline)

You need CTFd behind nginx, plus Loki and a log shipper. This repo does not include those services.

1. Merge `deploy/nginx-soc.conf` into your nginx config. Keep the `arachnid` log format exactly, because the dashboard parses it.
2. Create the login file for the dashboard: `htpasswd -c conf/nginx/.htpasswd <username>`. It is git-ignored. Never commit it.
3. Mount this folder at `/usr/share/nginx/soc` and the `.htpasswd` file at `/etc/nginx/.htpasswd` (see `deploy/docker-compose.soc.yml`).
4. Run Loki and ship the logs with labels `service="nginx"` for the access log, and `job="ctfd_files"` for CTFd's log files. Start from `deploy/promtail-config.example.yml`.
5. The dashboard listens on `127.0.0.1:8081` only. Reach it through an SSH tunnel:
   ```
   ssh -N -L 8081:127.0.0.1:8081 user@your-server
   ```
   Then open `http://localhost:8081/soc/` and sign in with the login from step 2.

The nginx config and compose file come from a working deployment. The promtail file is an untested example, so check it against your own setup.

## Privacy notice

`track.js` sends each logged-in player's **username, team name, the page they are on, and the label of the button or link they click** to your server every time they click, plus a heartbeat every 30 seconds while the tab is visible. It does not read form input, so passwords and flag text typed in forms are not sent through it. The access log also records a short, 8-character fragment of the CTFd session cookie.

If you run this at an event, tell the participants. Check your school's or organization's rules before collecting this data.

## Security notes

- Keep the SOC port on loopback and behind basic auth. It exposes player activity and flag submissions.
- The CTFd submissions log contains submitted flag text. Treat Loki and this dashboard as sensitive during an event.
- Do not commit real nginx configs, certificates, `.htpasswd` files or domain names.
# Arachnid_soc_dashboard
