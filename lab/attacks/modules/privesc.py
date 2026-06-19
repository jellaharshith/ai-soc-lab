"""T1548.003 — Abuse Elevation Control: sudo enumeration + SUID discovery.

Runs enumeration commands over SSH. Wazuh auditd rules fire on
sensitive binary execution and sudo invocations.
"""
import paramiko

TARGET_HOST = "localhost"
TARGET_PORT = 2222
TARGET_USER = "victim"
TARGET_PASS = "Password123!"


def _ssh_cmd(client, cmd):
    _, stdout, _ = client.exec_command(cmd)
    stdout.channel.recv_exit_status()
    return stdout.read().decode()


def run():
    c = paramiko.SSHClient()
    c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    c.connect(TARGET_HOST, port=TARGET_PORT, username=TARGET_USER,
              password=TARGET_PASS, timeout=5, look_for_keys=False, allow_agent=False)

    sudo_out  = _ssh_cmd(c, "sudo -l 2>&1")
    suid_out  = _ssh_cmd(c, "find / -perm -4000 -type f 2>/dev/null | head -10")
    world_out = _ssh_cmd(c, "find /etc -writable -type f 2>/dev/null | head -5")

    c.close()

    print(f"    [+] sudo -l: {sudo_out[:120].strip()!r}")
    print(f"    [+] SUID: {', '.join(suid_out.splitlines()[:4])}")
    if world_out.strip():
        print(f"    [+] world-writable /etc: {world_out.strip()[:80]}")
