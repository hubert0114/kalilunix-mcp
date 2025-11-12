# Kali Security MCP

**Kali Security MCP** exposes common penetration-testing utilities as MCP tools via `mcp.server.fastmcp.FastMCP`.  
This repository wraps native tools (e.g. `nmap`, `nikto`, `sqlmap`, `wpscan`, `dirb`, `hydra`, `searchsploit`, `msfconsole`) and returns cleaned, time‑limited outputs for programmatic use.

---

## What `server.py` does (short)
- Instantiates a `FastMCP` server named **"Kali Security Tools"**.
- Registers multiple `@mcp.tool()` functions which invoke native binaries via `subprocess`.
- Performs input sanitization and strips ANSI color codes from outputs.
- Uses per-tool timeouts (`TIMEOUTS`) to avoid long-running processes.
- Provides `find_wordlist()` that locates common wordlists or creates a minimal `/tmp/dirb_minimal.txt` for quick tests.

---

## Files of interest
- `server.py` — MCP server and tool wrappers.
- `Dockerfile` — builds a Kali-based image with required native tools and a Python venv.
- `docker-compose.yml` — service definition for running in Docker with `network_mode: host` and required capabilities.
- `requirements.txt` — Python dependencies.
- `claude_desktop_config.json` — (project-specific config).
- `logs/` (volume) — where container writes logs (mapped from host `./logs`).

---

## Docker (recommended) — how this repo runs in container

### docker-compose.yml (provided)
Your compose sets up a single service `kali-mcp` with:
- `network_mode: host` (container shares host network)
- `cap_add: NET_RAW, NET_ADMIN` (required for raw network operations like nmap)
- `security_opt: apparmor=unconfined` (relaxes apparmor)
- `volumes: ./logs:/home/kaliuser/app/logs` (persist logs)
- `restart: unless-stopped`

**Be aware:** `network_mode: host` and elevated capabilities make the container powerful — run only on trusted hosts.

### Dockerfile (provided)
Key points:
- Base image: `kalilinux/kali-rolling:latest`
- Installs tools: `nmap`, `nikto`, `sqlmap`, `wpscan`, `dirb`, `exploitdb`, `metasploit-framework`, `hydra`, plus Python and pip.
- Creates Python virtualenv at `/app/venv` and installs `requirements.txt`.
- Copies `server.py` into `/app` and runs it as root via the venv Python interpreter.

---

## Quick start — Docker Compose

1. Build & run:
```bash
# from repository root (where docker-compose.yml is)
docker-compose up --build


2. Run detached:

docker-compose up -d --build


3. View logs:

docker-compose logs -f


4. Stop:

docker-compose down



##Alternative — docker build & run (manual)
# build image
docker build -t kali-security-mcp:latest .

# run container (example)
docker run --rm -it \
  --network host \
  --cap-add NET_RAW --cap-add NET_ADMIN \
  --security-opt apparmor=unconfined \
  -v "$(pwd)/logs":/home/kaliuser/app/logs \
  --name kali-security-mcp \
  kali-security-mcp:latest


