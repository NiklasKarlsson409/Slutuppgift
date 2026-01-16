#!/bin/bash

output="data/linux_processes.json"
logfile="data/anomalies.log"

# Se till att data-mappen finns
mkdir -p data

log() {
    echo "$(date '+%Y-%m-%d %H:%M:%S') - $1" | tee -a "$logfile" >/dev/null
}

# Processlista
if ps -eo comm --no-headers >/dev/null 2>&1; then
    processes=$(ps -eo comm --no-headers)
else
    processes=$(ps | awk 'NR>1 {print $NF}' | tr -d '\r')
fi

# Riskprocesser (exempel)
risk=("nc" "netcat" "hydra" "john" "nc.exe" "netcat.exe" "hydra.exe" "john.exe")

#Bygger JSON
json="{\"processes\": ["

for p in $processes; do
    json="$json{\"name\": \"$p\"},"
done

json="${json%,}]}"  # ta bort sista kommatecknet och stäng JSON
echo "$json" > "$output"

# Detektion av riskprocesser
for r in "${risk[@]}"; do
    if echo "$processes" | grep -q "$r"; then
        log "VARNING – Riskprocess upptäckt: $r"
    fi
done

log "Linux-kontroll klar."