#!/bin/bash

# Usage: ./deploy_server.sh [--gui]
#   --gui  restart only the GUI (httpd), leave Supervisor services running;
#          refuses to deploy when DB migrations are pending (they need the
#          services stopped -- run without --gui)

# Stop on the first failed command (failed pull, migration, ...)
set -e

GUI_ONLY=0
for arg in "$@"; do
    case "$arg" in
        --gui) GUI_ONLY=1 ;;
        *) echo "Unknown option: $arg (usage: $0 [--gui])"; exit 1 ;;
    esac
done

# 1. Pull kódu z aktuálnej vetvy (len fast-forward, pri rozchode vetiev skončí)
git pull --ff-only
echo "code was pulled"

if [ "$GUI_ONLY" -eq 1 ]; then
    # Bežiace služby zapisujú do DB a migrácie prebudovávajú tabuľky -> pri --gui sa nemigruje
    if ! ./install/migrate.sh --check; then
        echo "--gui: DB migrations are pending, run $0 without --gui (stops the services first)"
        exit 1
    fi
else
    # Zastavenie služieb pred migráciou, aby počas zálohy a migrácie nezapisovali do DB
    # (znova sa spustia reštartom v kroku 3)
    echo "Stopping Supervisor services before migration..."
    for service in activity_scanner db_cleaner evaluator honeynetasia2evaluator tpot2evaluator warden2evaluator; do
        supervisorctl stop "$service" || true  # already stopped is fine
    done

    # Pri chybe migrácie skončiť: služby zostanú zastavené, záloha DB je v <db_dir>/backup/
    if ! ./install/migrate.sh; then
        echo "Migration failed - services were NOT restarted, check the output above"
        exit 1
    fi
fi

# 2. Reštart GUI (httpd)
sudo systemctl restart httpd 
echo "GUI was restarted"

if [ "$GUI_ONLY" -eq 1 ]; then
    echo "--gui: Supervisor services were not restarted"
    exit 0
fi

# 3. Pridanie nových služieb: .ini z repozitára, ktoré v Supervisore ešte nie sú
#    (existujúce .ini sa neprepisujú, môžu mať úpravy pre server)
SUPERVISOR_CONF_DIR=/etc/url_evaluator/supervisord.conf.d
NEW_SERVICES=0
for ini in ./install/supervisord.conf.d/*.ini; do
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
    supervisorctl reread
    supervisorctl update
fi

# 4. Reštart bežiacich služieb v Supervisorovi
echo "Restarting running Supervisor services..."

# Zoznam bežiacich služieb zistených zo statusu (vrátane MISP exportérov)
SERVICES="activity_scanner db_cleaner evaluator honeynetasia2evaluator tpot2evaluator warden2evaluator evaluator2misp evaluator2misp_bysource evaluator2misp_sightings"

for service in $SERVICES; do
    echo "Restarting $service..."
    supervisorctl restart "$service" || echo "Restart of $service failed, see the status below"
done

echo "All running Supervisor services were restarted."

sudo systemctl restart httpd
echo "httpd was restarted"

# 5. Zobrazenie aktuálneho statusu všetkých služieb
echo "========================================="
supervisorctl status
echo "========================================="