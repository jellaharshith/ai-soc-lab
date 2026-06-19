"""Response tool — lab-scoped containment actions via Docker SDK.

Allowlist: only victim containers may be acted on.
All actions are logged with timestamps.
"""
import datetime
import docker as docker_sdk

ALLOWED = {"victim-ubuntu", "victim-ssh", "victim-web"}


def _docker():
    return docker_sdk.from_env()


def _ts() -> str:
    return datetime.datetime.utcnow().isoformat() + "Z"


def isolate_container(container_name: str) -> dict:
    """Stop a victim container (simulates host isolation)."""
    if container_name not in ALLOWED:
        return {"success": False, "error": f"{container_name!r} not in containment allowlist: {sorted(ALLOWED)}"}
    try:
        c = _docker().containers.get(container_name)
        c.stop(timeout=5)
        return {"success": True, "action": "isolated", "container": container_name, "timestamp": _ts()}
    except Exception as e:
        return {"success": False, "error": str(e)}


def block_ip_on_container(container_name: str, ip: str) -> dict:
    """Add iptables DROP rule for an IP on a victim container."""
    import ipaddress
    if container_name not in ALLOWED:
        return {"success": False, "error": f"{container_name!r} not in allowlist"}
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return {"success": False, "error": f"invalid IP: {ip!r}"}
    try:
        c = _docker().containers.get(container_name)
        result = c.exec_run(f"iptables -I INPUT -s {ip} -j DROP", privileged=True)
        return {
            "success": result.exit_code == 0,
            "action": "ip_blocked",
            "container": container_name,
            "blocked_ip": ip,
            "timestamp": _ts(),
        }
    except Exception as e:
        return {"success": False, "error": str(e)}


def kill_process(container_name: str, pid: int) -> dict:
    """Kill a process by PID inside a victim container."""
    if container_name not in ALLOWED:
        return {"success": False, "error": f"{container_name!r} not in allowlist"}
    try:
        c = _docker().containers.get(container_name)
        result = c.exec_run(f"kill -9 {int(pid)}")
        return {
            "success": result.exit_code == 0,
            "action": "process_killed",
            "container": container_name,
            "pid": pid,
            "timestamp": _ts(),
        }
    except Exception as e:
        return {"success": False, "error": str(e)}


def restore_container(container_name: str) -> dict:
    """Restart a previously isolated container."""
    if container_name not in ALLOWED:
        return {"success": False, "error": f"{container_name!r} not in allowlist"}
    try:
        c = _docker().containers.get(container_name)
        c.start()
        return {"success": True, "action": "restored", "container": container_name, "timestamp": _ts()}
    except Exception as e:
        return {"success": False, "error": str(e)}
