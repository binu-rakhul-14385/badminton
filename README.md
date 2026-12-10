# Badminton server (moved out of Phoenix, 2026-12-04)

- **Hosted:** mdmqa-w11-5, Windows service `Badminton` (NSSM, auto start), `C:\Badminton\`, HTTPS port 1001 with the
  toolkit's `*.csez.zohocorpin.com` certificate (`C:\QA TOOL KIT\mdm-build-tool\certs\`, expires 2027-01-29 — renew there,
  then restart the service). Firewall rule `Badminton 1001`. Log `C:\Badminton\logs\service.log`.
- **Members:** https://mdmqa-w11-5.csez.zohocorpin.com:1001/ (same as /play) — tap your name. No passcode, names only.
- **Binu:** https://mdmqa-w11-5.csez.zohocorpin.com:1001/admin — dues, court payments, members, Who's in. Code 000000 (or 0000) = view only.
- **8:45 PM list:** Mon–Fri 20:45 IST, `play_slots` (6) players: people who did NOT play on the last game day first, then
  last day's players; tap order inside each group; the rest standby. Last game day = latest recorded day, else latest made list.
  Taps close when the list is made; the console can remake or clear it. The list is shown ONLY to Binu, in the console's
  third section "Players list" (with Copy list); members see "Taps are closed". Court spots are set to 8 (2026-12-04).
- **Console source:** `static/admin.html` is built by a script from `console-source-index.html` (Phoenix's old page).
- **Data (master):** `C:\Badminton\data\badminton.json` on w11-5 (Administrators + SYSTEM only). This folder holds only the code.
- **Deploy:** copy `server.py` + `static/*` to `C:\Badminton\`, then `C:\Badminton\nssm.exe restart Badminton`. Never copy `data/`.
- **Passcode reset:** delete `C:\Badminton\data\auth.json`, restart; the log prints a new one-time `/admin?key=…` link.
