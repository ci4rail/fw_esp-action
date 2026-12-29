#!/usr/bin/env bash
# Run a command in the container started by setup_devcontainer (ESP_DEVC_NAME).
# ENV_FILE: optional file with KEY=VALUE lines to set for the command

if [ "$#" -ne 1 ]; then
    echo "Usage: $0 <command>"
    exit 1
fi

command=$1
: "${ESP_DEVC_NAME:?setup_devcontainer has not run in this job}"

env_args=()
if [[ -n "${ENV_FILE:-}" ]]; then
    env_args=(--env-file "${ENV_FILE}")
fi

docker exec -u "$(id -u):$(id -g)" "${env_args[@]}" "${ESP_DEVC_NAME}" bash -c "source /opt/esp/idf/export.sh && ${command}"
