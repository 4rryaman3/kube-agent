"""Upload, deploy, and retrieve the gateway CA over one verified SSH session."""

import argparse
import errno
import hashlib
import re
import shlex
import sys
import warnings
from getpass import GetPassWarning, getpass
from pathlib import Path

try:
    import paramiko
except ImportError:
    sys.exit("Gateway deployment requires Paramiko. Run: python -m pip install paramiko")


def remote_command(client, command, *, password=None, capture=False):
    transport = client.get_transport()
    with transport.open_session(timeout=20) as channel:
        channel.set_combine_stderr(True)
        channel.exec_command(command)
        if password is not None:
            channel.sendall((password + "\n").encode("utf-8"))
        channel.shutdown_write()
        with channel.makefile("rb") as output:
            if capture:
                result = output.read().decode("utf-8", errors="replace").strip()
            else:
                for line in output:
                    print(line.decode("utf-8", errors="replace").rstrip(), flush=True)
                result = ""
        return channel.recv_exit_status(), result


def checksum(path):
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(65536), b""):
            digest.update(block)
    return digest.hexdigest()


def remove_stage(sftp, stage, files):
    try:
        for name in files:
            try:
                sftp.remove(f"{stage}/{name}")
            except OSError as exc:
                if exc.errno != errno.ENOENT:
                    raise
        sftp.rmdir(stage)
    except (OSError, paramiko.SSHException):
        print(f"Could not clean up private staging on the gateway: {stage}", file=sys.stderr)


def deploy(client, local_stage, certificate_path, password, *, adopt_existing=False):
    status, uid = remote_command(client, "id -u", capture=True)
    if status != 0 or not uid.isdecimal():
        raise RuntimeError("Could not determine the Linux login user's UID.")

    commands = ["bash", "docker", "curl", "flock", "sha256sum", "tar"]
    if uid != "0":
        commands.append("sudo")
    check = " && ".join(f"command -v {name} >/dev/null" for name in commands)
    status, _ = remote_command(client, check)
    if status != 0:
        raise RuntimeError("Missing Linux deployment tools: " + ", ".join(commands) + ".")

    files = ["gateway.env", "deploy-gateway-docker.sh", "gateway-source.tar.gz"]
    if (local_stage / "pam-ca.pem").is_file():
        files.append("pam-ca.pem")
    digest = checksum(local_stage / "gateway-source.tar.gz")

    with client.open_sftp() as sftp:
        status, stage = remote_command(client, "umask 077; mktemp -d /tmp/securden-deploy.XXXXXXXX", capture=True)
        if status != 0 or not re.fullmatch(r"/tmp/securden-deploy\.[A-Za-z0-9]{8}", stage):
            raise RuntimeError("Could not create the private staging directory on Linux.")
        cleanup_allowed = True
        try:
            for name in files:
                sftp.put(str(local_stage / name), f"{stage}/{name}")
                sftp.chmod(f"{stage}/{name}", 0o600)

            command = ["bash", f"{stage}/deploy-gateway-docker.sh", stage, digest]
            if adopt_existing:
                command.append("--adopt-existing")
            sudo_password = None
            if uid != "0":
                if password:
                    command = ["sudo", "-S", "-p", "", "--"] + command
                    sudo_password = password
                else:
                    command = ["sudo", "-n", "--"] + command
            print("Building and verifying the gateway on Linux.", flush=True)
            cleanup_allowed = False
            status, _ = remote_command(client, shlex.join(command), password=sudo_password)
            if status == -1:
                raise RuntimeError("The SSH connection closed before Linux reported the deployment result.")
            cleanup_allowed = True
            if status != 0:
                raise RuntimeError(f"Gateway installation exited with status {status}. See the Linux error above.")

            try:
                with sftp.open(f"{stage}/gateway-ca.crt", "rb") as source:
                    ca = source.read(65537)
                if len(ca) > 65536 or not ca.startswith(b"-----BEGIN CERTIFICATE-----"):
                    raise OSError("Linux did not provide a valid public CA file.")
                with certificate_path.open("xb") as destination:
                    destination.write(ca)
            except (OSError, paramiko.SSHException) as exc:
                raise RuntimeError(
                    "The gateway was deployed, but its public CA could not be saved on Windows. "
                    "Retrieve /var/lib/securden-kube-gateway/pki/ca.crt from the running gateway container."
                ) from exc
            print(f"Gateway public CA saved to {certificate_path}.")
        finally:
            if cleanup_allowed:
                remove_stage(sftp, stage, files + ["gateway-ca.crt"])
            else:
                print(f"Deployment result unconfirmed. Check the gateway before cleaning up {stage}.", file=sys.stderr)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target")
    parser.add_argument("port", type=int)
    parser.add_argument("stage", type=Path)
    parser.add_argument("certificate", type=Path)
    parser.add_argument("--adopt-existing", action="store_true")
    parser.add_argument("--identity", type=Path, help="private key file to authenticate with")
    args = parser.parse_args()
    user, host = args.target.split("@", 1)
    if args.certificate.exists():
        raise RuntimeError("The destination already exists. Choose an unused gateway CA filename.")

    with paramiko.SSHClient() as client:
        client.set_missing_host_key_policy(paramiko.RejectPolicy())
        known_hosts = Path.home() / ".ssh" / "known_hosts"
        if known_hosts.is_file():
            client.load_host_keys(str(known_hosts))
        host_key_name = host if args.port == 22 else f"[{host}]:{args.port}"
        if client.get_host_keys().lookup(host_key_name) is None:
            raise RuntimeError(
                "This host is missing from Windows OpenSSH known_hosts. Verify its SSH fingerprint "
                f"using ssh -p {args.port} {args.target}, then rerun the deployment."
            )
        if args.identity and not sys.stdin.isatty():
            password = ""  # automation with an explicit key: sudo must be passwordless
        else:
            with warnings.catch_warnings():
                warnings.simplefilter("error", GetPassWarning)
                password = getpass("Linux SSH/sudo password (Enter for key with no sudo password): ")
        connect_args = {}
        if args.identity:
            connect_args = {"key_filename": str(args.identity), "look_for_keys": False, "allow_agent": False}
        client.connect(
            host, port=args.port, username=user, password=password or None,
            timeout=15, banner_timeout=15, auth_timeout=20, **connect_args,
        )
        client.get_transport().set_keepalive(20)
        deploy(client, args.stage, args.certificate, password, adopt_existing=args.adopt_existing)


if __name__ == "__main__":
    try:
        main()
    except paramiko.PasswordRequiredException:
        sys.exit("The identity file is passphrase-protected. Use an unencrypted deployment key or the password prompt.")
    except paramiko.BadHostKeyException:
        sys.exit("The gateway host key changed. Verify the fingerprint with the gateway administrator.")
    except paramiko.AuthenticationException:
        sys.exit("SSH authentication failed. Check the Linux login, password, or SSH key.")
    except (RuntimeError, OSError, paramiko.SSHException, GetPassWarning, EOFError) as error:
        sys.exit(str(error) or "An interactive Windows console is required for the password prompt.")
    except KeyboardInterrupt:
        sys.exit("Deployment interrupted.")
