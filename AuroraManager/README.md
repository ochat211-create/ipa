# AURORA IOS Manager

Centralized license key, USD credit, role hierarchy, HWID binding, and REST authentication platform for **AURORA IOS**.

## Stack
- **Backend**: Node.js 20 LTS + Express + Argon2id + Helmet + CSRF + Rate Limiting
- **Database**: PostgreSQL 16 (localhost-only, parameterized queries, atomic `FOR UPDATE` transactions, immutable `audit_logs`)
- **Frontend**: Adapted dark monochrome UI with 8 languages matching AURORA IOS (`en`, `id`, `vi`, `th`, `tr`, `ar` RTL, `zh`, `pt`)
- **Operations**: PM2 + Nginx reverse proxy

## Operational Commands
```bash
cd /root/AuroraManager
./install.sh      # Install deps & initialize DB
./start.sh        # Start under PM2
./restart.sh      # Restart under PM2
./stop.sh         # Stop PM2 service
./backup.sh       # Create compressed PostgreSQL backup in backups/
./restore.sh backups/<file>.sql.gz
npm test          # Run full integration & security test suite
```

## Auto-Start After VPS Reboot
```bash
pm2 startup systemd -u root --hp /root
pm2 save
```

## Switching from VPS IP to Domain + HTTPS
1. Point your domain A record to `43.156.44.219`.
2. Update `/etc/nginx/sites-available/aurora-manager` with your `server_name` and run `certbot --nginx -d <your-domain>`.
3. Update `/root/AuroraManager/.env`:
   - `APP_URL=https://<your-domain>`
   - `COOKIE_SECURE=true`
   - `ALLOWED_ORIGINS=https://<your-domain>`
4. Run `./restart.sh`.
