# Linux service

Install code and the virtual environment under /opt/mesh-parser (read-only for the service user).
Create the dedicated system user mesh-parser and group, and a private state directory
/var/lib/mesh-parser owned by that user (0700). Copy mesh-parser.env.example to
/etc/mesh-parser/mesh-parser.env (root-owned, mode 0600) and adjust paths and proxy.
Install mesh-parser.service in /etc/systemd/system.

Before starting the daemon, perform QR login as the service user with the same
MESH_SESSION_FILE and proxy configuration; do not run the daemon concurrently.
For example, from /opt/mesh-parser use:
```bash
sudo -u mesh-parser env MESH_SESSION_FILE=/var/lib/mesh-parser/session.json .venv/bin/python mesh_client.py qr-login
```
Supply the configured proxy environment securely if required.

Run systemctl daemon-reload, systemctl enable --now mesh-parser and
journalctl -u mesh-parser -n 100. HTTP is off by default for this unit.
If exporting to AMA, grant only the needed read access to an explicitly configured
MESH_BOT_DIR and adjust ReadWritePaths and permissions accordingly. Never expose
the private session, logs, or account state to the application or the web.
