#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

stage=${1:?staging directory required}
checksum=${2:?source archive checksum required}
adopt=${3-}
if [[ ! $stage =~ ^/tmp/securden-deploy\.[A-Za-z0-9]{8}$ || ! -d $stage || -L $stage ]]; then
    echo 'Invalid deployment staging directory.' >&2
    exit 1
fi
state=/var/lib/securden-kube-gateway
state_path=$state
state_mount="type=bind,source=$state,target=$state"
gateway_user=65532:65532
existing=""
existing_running=false
ca_path="$stage/pam-ca.pem"
ca_backup=""
config_root=/etc/securden-kube-gateway/deployments
name=securden-kube-gateway
label=com.securden.gateway.windows-deploy
release="$(date -u +%Y%m%dT%H%M%SZ)-${stage##*.}"
image="securden/kube-gateway:$release"
previous=""
previous_stopped=0
new_container=""
installation=""
build=""
deployed=0

restore() {
    local result=$?
    if [[ $deployed -eq 0 ]]; then
        if [[ -n $new_container ]]; then
            docker rm -f "$new_container" >/dev/null || true
        fi
        if [[ -n $previous ]]; then
            if ! docker rename "$previous" "$name" ||
                { [[ $existing_running == true ]] && ! docker start "$name" >/dev/null; }; then
                echo "Could not restore the previous container: $previous" >&2
            fi
        elif [[ $previous_stopped -eq 1 ]]; then
            docker start "$name" >/dev/null || echo "Could not restart $name" >&2
        fi
    fi
    if [[ -n $installation ]]; then
        rm -f -- "$installation/gateway.env"
    fi
    if [[ -n $build ]]; then
        rm -rf -- "$build"
    fi
    if [[ -n $ca_backup ]]; then
        rm -f -- "$ca_backup"
    fi
    rm -f -- "$stage/gateway.env"
    exit "$result"
}
trap restore EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP

exec 9>/run/lock/securden-kube-gateway-deploy.lock
flock -n 9 || { echo 'A gateway deployment is already running.' >&2; exit 1; }
if [[ ! $checksum =~ ^[a-f0-9]{64}$ ]] ||
    ! printf '%s  %s\n' "$checksum" "$stage/gateway-source.tar.gz" | sha256sum --check --status; then
    echo 'The gateway source archive failed checksum verification.' >&2
    exit 1
fi
if [[ $(docker info --format '{{.OSType}}') != linux ]]; then
    echo 'The target must run Linux Docker containers.' >&2
    exit 1
fi

pam_url=$(sed -n 's/^PAM_BASE_URL=//p' "$stage/gateway.env")
public_url=$(sed -n 's/^GATEWAY_PUBLIC_URL=//p' "$stage/gateway.env")
app_id=$(sed -n 's/^APP_SERVER_ID=//p' "$stage/gateway.env")
listen=$(sed -n 's/^LISTEN_ADDR=://p' "$stage/gateway.env")
if [[ ! $pam_url =~ ^https:// || ! $public_url =~ ^https:// || ! $app_id =~ ^[0-9]+$ || ! $listen =~ ^[0-9]+$ ]]; then
    echo 'The gateway environment file is incomplete.' >&2
    exit 1
fi

if existing=$(docker container inspect --format '{{.Id}}' "$name" 2>/dev/null); then
    owned=$(docker inspect --format '{{index .Config.Labels "com.securden.gateway.windows-deploy"}}' "$existing")
    if [[ $owned != true && $adopt != --adopt-existing ]]; then
        echo "Container $name already exists. Use -AdoptExisting to reuse its registration and state." >&2
        exit 1
    fi
    network=$(docker inspect --format '{{.HostConfig.NetworkMode}}' "$existing")
    existing_env=$(docker inspect --format '{{range .Config.Env}}{{println .}}{{end}}' "$existing")
    old_state=$(sed -n 's/^STATE_DIR=//p' <<<"$existing_env")
    old_public_url=$(sed -n 's/^GATEWAY_PUBLIC_URL=//p' <<<"$existing_env")
    old_listener=$(sed -n 's/^LISTEN_ADDR=//p' <<<"$existing_env")
    old_pam_ca=$(sed -n 's/^PAM_CA_FILE=//p' <<<"$existing_env")
    custom_tls=$(grep -Ec '^SERVER_(CERT|KEY)_FILE=.+' <<<"$existing_env" || true)
    unset existing_env
    if [[ $network != host || ${old_state:-$state} != "$state" || ${old_listener:-:8443} != ":$listen" ||
          "${old_public_url%/}" != "${public_url%/}" || $custom_tls -ne 0 ]]; then
        echo 'Existing gateway uses a different network, state location, listener, gateway URL, or custom TLS configuration. It was left in place.' >&2
        exit 1
    fi
    mount=$(docker inspect --format '{{range .Mounts}}{{if eq .Destination "/var/lib/securden-kube-gateway"}}{{printf "%s|%s|%s|%t" .Type .Source .Name .RW}}{{end}}{{end}}' "$existing")
    IFS='|' read -r mount_type state_path mount_name writable <<<"$mount"
    if [[ $writable != true || $state_path != /* || $state_path == *,* ]]; then
        echo 'Existing gateway has no supported writable persistent state mount. It was left in place.' >&2
        exit 1
    fi
    case "$mount_type" in
        bind) state_mount="type=bind,source=$state_path,target=$state" ;;
        volume)
            if [[ ! $mount_name =~ ^[A-Za-z0-9][A-Za-z0-9_.-]*$ ||
                  $(docker volume inspect --format '{{.Driver}}/{{len .Options}}' "$mount_name") != local/0 ]]; then
                echo 'Existing gateway state volume is not a plain local Docker volume.' >&2
                exit 1
            fi
            state_mount="type=volume,source=$mount_name,target=$state"
            ;;
        *)
            echo 'Existing gateway state uses an unsupported mount type.' >&2
            exit 1
            ;;
    esac
    if [[ ! -s $state_path/app_server_registration.json || ! -s $state_path/pki/ca.crt ]]; then
        echo 'Existing gateway registration or public CA could not be found on its state mount.' >&2
        exit 1
    fi
    if [[ ! -f $ca_path && -n $old_pam_ca ]]; then
        if [[ $old_pam_ca != /* ]]; then
            echo 'Pass the PAM CA file explicitly because the existing container uses a relative CA path.' >&2
            exit 1
        fi
        ca_backup=$(mktemp /tmp/securden-pam-ca.XXXXXXXX)
        if ! docker cp -L "$existing:$old_pam_ca" "$ca_backup" ||
            ! grep -q '^-----BEGIN CERTIFICATE-----' "$ca_backup" || grep -q 'PRIVATE KEY' "$ca_backup"; then
            echo 'Could not reuse the existing public PAM CA. Pass its PEM file explicitly.' >&2
            exit 1
        fi
        ca_path=$ca_backup
    fi
    existing_user=$(docker inspect --format '{{.Config.User}}' "$existing")
    if [[ $(stat -c %u "$state_path") == 0 && $existing_user =~ ^(0|root|0:0|root:root)?$ ]]; then
        gateway_user=0:0
    fi
fi
if [[ -L $state_path || ( -e $state_path && ! -d $state_path ) ]]; then
    echo "Invalid gateway state directory: $state_path" >&2
    exit 1
fi
registration="$state_path/app_server_registration.json"
if [[ -f $registration ]]; then
    registered_id=$(sed -nE 's/.*"app_server_id"[[:space:]]*:[[:space:]]*([0-9]+)[[:space:]]*[,}].*/\1/p' "$registration")
    registered_pam=$(sed -nE 's#.*"webhook_url"[[:space:]]*:[[:space:]]*"(https://[^"/?#[:space:]]+)/kubernetes/internal/events".*#\1#p' "$registration")
    if [[ ! $registered_id =~ ^[0-9]+$ || -z $registered_pam ]]; then
        echo 'Could not read the existing gateway registration. The container and state were left in place.' >&2
        exit 1
    fi
    if [[ $registered_id != "$app_id" || $registered_pam != "${pam_url%/}" ]]; then
        printf 'Saved registration: APP_SERVER_ID=%s PAM_BASE_URL=%s\n' "$registered_id" "$registered_pam" >&2
        printf 'Deployment request: APP_SERVER_ID=%s PAM_BASE_URL=%s\n' "$app_id" "${pam_url%/}" >&2
        echo 'Use the saved values to upgrade this gateway. A different PAM server needs a separate gateway registration and state.' >&2
        exit 1
    fi
fi
if [[ ! -d $state_path ]]; then
    install -d -m 0700 -o 65532 -g 65532 "$state_path"
elif [[ $(stat -c %u "$state_path") != "${gateway_user%:*}" ]]; then
    echo "Gateway state at $state_path must be owned by UID ${gateway_user%:*}." >&2
    exit 1
fi

if [[ -z $existing ]] && ss -H -ltn "sport = :$listen" 2>/dev/null | grep -q .; then
    echo "Port $listen is already in use by another process on this host. Choose a different LISTEN_ADDR or stop it first." >&2
    exit 1
fi

probe_args=(--silent --show-error --connect-timeout 8 --max-time 15 --output /dev/null)
if [[ -f $ca_path ]]; then
    probe_args+=(--cacert "$ca_path")
fi
echo 'Checking HTTPS from this host to PAM.'
curl "${probe_args[@]}" "$pam_url"

build=$(mktemp -d /tmp/securden-gateway-build.XXXXXXXX)
tar --extract --gzip --no-same-owner --no-same-permissions --file "$stage/gateway-source.tar.gz" --directory "$build"
docker build --target gateway -t "$image" -f "$build/deploy/Dockerfile" "$build"

installation="$config_root/$release"
install -d -m 0700 "$installation"
install -m 0600 -- "$stage/gateway.env" "$installation/gateway.env"
mounts=(--mount "$state_mount")
if [[ -f $ca_path ]]; then
    install -m 0444 -- "$ca_path" "$installation/pam-ca.pem"
    printf '\nPAM_CA_FILE=/securden-pam-ca.pem\n' >>"$installation/gateway.env"
    mounts+=(--mount "type=bind,source=$installation/pam-ca.pem,target=/securden-pam-ca.pem,readonly")
fi

if [[ -n $existing ]]; then
    if [[ $(docker container inspect --format '{{.Id}}' "$name") != "$existing" ]]; then
        echo 'The gateway container changed during the build. Deployment stopped before replacing it.' >&2
        exit 1
    fi
    backup="$name-backup-$release"
    existing_running=$(docker inspect --format '{{.State.Running}}' "$existing")
    if [[ $existing_running == true ]]; then
        docker stop "$existing" >/dev/null
        previous_stopped=1
    fi
    docker rename "$existing" "$backup"
    previous="$backup"
fi
new_container=$(docker create --name "$name" --label "$label=true" \
    --network host --user "$gateway_user" --env-file "$installation/gateway.env" "${mounts[@]}" "$image")
docker start "$new_container" >/dev/null
for ((attempt=1; attempt<=30; attempt++)); do
    if [[ $(docker inspect --format '{{.State.Running}}' "$new_container") != true ]]; then
        echo 'The gateway container exited before it could become healthy.' >&2
        break
    fi
    if [[ -s $state_path/pki/ca.crt && -s $registration ]] &&
        curl --silent --fail --connect-timeout 2 --max-time 3 --noproxy '*' \
            --cacert "$state_path/pki/ca.crt" --output /dev/null "https://localhost:$listen/healthz"; then
        install -m 0644 -- "$state_path/pki/ca.crt" "$stage/gateway-ca.crt"
        docker update --restart unless-stopped "$new_container" >/dev/null
        deployed=1
        echo "Gateway HTTPS health verified on port $listen."
        if [[ -n $previous ]]; then echo "Previous container retained as $previous."; fi
        exit 0
    fi
    sleep 2
done
echo 'The new gateway did not become healthy. Restoring the previous container if present.' >&2
exit 1
