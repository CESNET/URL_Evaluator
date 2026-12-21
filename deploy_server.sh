#!/bin/bash

# Deploy URL Evaluator on the server, see usage() below or run: ./deploy_server.sh --help

# Stop on the first failed command (failed pull, migration, ...)
set -e

SUPERVISOR_REPO_DIR=./install/supervisord.conf.d
SUPERVISOR_CONF_DIR=/etc/url_evaluator/supervisord.conf.d
# Supervisor Evaluatora sa ovláda cez evaluatorctl (= supervisorctl -c /etc/url_evaluator/supervisord.conf),
# so sudo, lebo jeho socket je 0770 url_evaluator:url_evaluator

# usage [exit_code] -- vypíše help a skončí (0 pri --help, inak 1)
usage() {
    cat <<EOF
Usage: $0 <all|gui|MODULE|-h|--help>

Parameters (exactly one is required):
  all      full deploy:
             1. git pull
             2. install missing Python packages (pip_requirements.txt)
             3. stop Supervisor services that write to the DB
             4. run DB migrations (abort on failure, services stay stopped)
             5. restart GUI (httpd)
             6. add new Supervisor services (.ini not yet in Supervisor)
             7. restart all Supervisor services
             8. show Supervisor status
  gui      GUI only, Supervisor services keep running:
             1. git pull
             2. install missing Python packages
             3. abort if DB migrations are pending (use "all")
             4. restart GUI (httpd)
  MODULE   one Supervisor service only, GUI is not restarted:
             1. git pull
             2. install missing Python packages
             3. abort if DB migrations are pending (use "all")
             4. add the service to Supervisor if it is not there yet
             5. restart the service
             6. show Supervisor status
           MODULE is one of: $(ls "$SUPERVISOR_REPO_DIR" | sed -n 's/\.ini$//p' | tr '\n' ' ')
  -h, --help  show this help
EOF
    exit "${1:-1}"
}

# Povinný práve jeden parameter, kontrola ešte pred pullom
[ "$#" -eq 1 ] || usage
MODE="$1"
case "$MODE" in
    -h|--help) usage 0 ;;
    all|gui) ;;
    *) [ -f "$SUPERVISOR_REPO_DIR/$MODE.ini" ] || { echo "Unknown module: $MODE"; usage; } ;;
esac

# 1. Pull kódu z aktuálnej vetvy (len fast-forward, pri rozchode vetiev skončí)
# TODO: dočasne vypnuté, kód sa na server dostáva ručne (fetch/switch/reset)
# git pull --ff-only
# echo "code was pulled"

# 1b. Python závislosti: inštalovať len ak niečo z pip_requirements.txt chýba alebo nesedí verzia
#     (systémový python3, ten istý používa mod_wsgi aj Supervisor služby)
PYTHON=/usr/bin/python3
REQUIREMENTS=./install/pip_requirements.txt
if ! "$PYTHON" -W ignore - "$REQUIREMENTS" <<'EOF'
import re
import sys
from importlib.metadata import distributions

def norm(name):
    return re.sub(r"[-_.]+", "-", name).lower()

installed = {norm(d.metadata["Name"]): d.version for d in distributions() if d.metadata["Name"]}

missing = []
with open(sys.argv[1]) as f:
    for line in f:
        req = line.split("#", 1)[0].strip()
        if not req:
            continue
        # podporované zápisy: "balik" a "balik==verzia"; iné špecifikátory -> radšej inštalovať
        m = re.fullmatch(r"([A-Za-z0-9._-]+)(?:==([A-Za-z0-9.*+!-]+))?", req)
        if not m:
            missing.append(f"{req} (unsupported specifier, cannot check)")
            continue
        name, pinned = norm(m.group(1)), m.group(2)
        if name not in installed:
            missing.append(f"{req} (not installed)")
        elif pinned and installed[name] != pinned:
            missing.append(f"{req} (installed {installed[name]})")

if missing:
    print("Missing or outdated Python packages:")
    for m in missing:
        print(f"  - {m}")
    sys.exit(1)
EOF
then
    echo "Installing Python packages from $REQUIREMENTS..."
    sudo "$PYTHON" -m pip install -q -r "$REQUIREMENTS"
    echo "Python packages were installed"
else
    echo "Python packages are up to date"
fi

if [ "$MODE" != "all" ]; then
    # Bežiace služby zapisujú do DB a migrácie prebudovávajú tabuľky -> mimo "all" sa nemigruje
    if ! ./install/migrate.sh --check; then
        echo "$MODE: DB migrations are pending, run \"$0 all\" (stops the services first)"
        exit 1
    fi
else
    # Zastavenie služieb pred migráciou, aby počas zálohy a migrácie nezapisovali do DB
    # (znova sa spustia reštartom v kroku 3)
    echo "Stopping Supervisor services before migration..."
    for service in activity_scanner db_cleaner evaluator honeynetasia2evaluator tpot2evaluator warden2evaluator; do
        sudo evaluatorctl stop "$service" || true  # already stopped is fine
    done

    # Pri chybe migrácie skončiť: služby zostanú zastavené, záloha DB je v <db_dir>/backup/
    if ! ./install/migrate.sh; then
        echo "Migration failed - services were NOT restarted, check the output above"
        exit 1
    fi
fi

# 2. Reštart GUI (httpd) -- pri "all" a "gui"
if [ "$MODE" = "all" ] || [ "$MODE" = "gui" ]; then
    sudo systemctl restart httpd
    echo "GUI was restarted"
fi

if [ "$MODE" = "gui" ]; then
    echo "gui: Supervisor services were not restarted"
    exit 0
fi

# 3. Pridanie nových služieb: .ini z repozitára, ktoré v Supervisore ešte nie sú
#    (existujúce .ini sa neprepisujú, môžu mať úpravy pre server);
#    pri MODULE len .ini daného modulu
if [ "$MODE" = "all" ]; then
    INI_FILES="$SUPERVISOR_REPO_DIR/*.ini"
else
    INI_FILES="$SUPERVISOR_REPO_DIR/$MODE.ini"
fi
NEW_SERVICES=0
for ini in $INI_FILES; do
    target="$SUPERVISOR_CONF_DIR/$(basename "$ini")"
    if [ ! -e "$target" ]; then
        echo "Adding new Supervisor service $(basename "$ini" .ini)..."
        sudo cp "$ini" "$target"
        sudo chown url_evaluator:url_evaluator "$target"
        NEW_SERVICES=1
    fi
done
if [ "$NEW_SERVICES" -eq 1 ]; then
    # reread načíta nové .ini, update ich pridá a spustí
    sudo evaluatorctl reread
    sudo evaluatorctl update
    echo "New Supervisor services were added and started"
fi

# 4. Reštart služieb v Supervisorovi
if [ "$MODE" = "all" ]; then
    echo "Restarting running Supervisor services..."

    # Zoznam bežiacich služieb zistených zo statusu (vrátane MISP exportérov)
    SERVICES="activity_scanner db_cleaner evaluator honeynetasia2evaluator tpot2evaluator warden2evaluator evaluator2misp evaluator2misp_bysource evaluator2misp_sightings"

    for service in $SERVICES; do
        echo "Restarting $service..."
        sudo evaluatorctl restart "$service" || echo "Restart of $service failed, see the status below"
    done

    echo "All running Supervisor services were restarted."
else
    echo "Restarting $MODE..."
    sudo evaluatorctl restart "$MODE" || echo "Restart of $MODE failed, see the status below"
fi

# 5. Zobrazenie aktuálneho statusu všetkých služieb
echo "========================================="
sudo evaluatorctl status
echo "========================================="