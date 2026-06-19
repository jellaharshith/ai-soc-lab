"""Detection tool — read and deploy Wazuh local rules via Docker SDK."""
import io, tarfile, re
import docker as docker_sdk

MANAGER_CONTAINER = "ai-soc-lab-wazuh.manager-1"
RULES_PATH = "/var/ossec/etc/rules/local_rules.xml"


def _docker():
    return docker_sdk.from_env()


def get_current_rules() -> str:
    """Read local_rules.xml from the Wazuh manager container."""
    try:
        c = _docker().containers.get(MANAGER_CONTAINER)
        bits, _ = c.get_archive(RULES_PATH)
        buf = b"".join(bits)
        with tarfile.open(fileobj=io.BytesIO(buf)) as tf:
            member = tf.getmembers()[0]
            return tf.extractfile(member).read().decode()
    except Exception as e:
        return f"error: {e}"


def deploy_rule(rule_xml: str) -> dict:
    """Append rule_xml (a single <rule> element) to local_rules.xml and reload manager.

    Safety: validates structure before deploy. No <script> or XXE vectors allowed.
    """
    if not _validate(rule_xml):
        return {"success": False, "error": "Invalid rule XML — must be a <rule> with <description>. No scripts."}

    current = get_current_rules()
    if current.startswith("error:"):
        return {"success": False, "error": current}

    # Inject rule before last </group> closing tag
    if "</group>" in current:
        new_xml = current.rstrip().rsplit("</group>", 1)
        new_xml = f"{new_xml[0]}  {rule_xml.strip()}\n</group>{new_xml[1]}"
    else:
        new_xml = current.rstrip() + f'\n<group name="local,custom,">\n  {rule_xml.strip()}\n</group>\n'

    try:
        c = _docker().containers.get(MANAGER_CONTAINER)
        _put_file(c, RULES_PATH, new_xml.encode())
        result = c.exec_run("/var/ossec/bin/wazuh-control restart", demux=True)
        stdout = (result.output[0] or b"").decode()
        if "error" in stdout.lower():
            return {"success": False, "error": stdout}
        return {"success": True, "message": "Rule deployed and manager reloaded", "output": stdout[-200:]}
    except Exception as e:
        return {"success": False, "error": str(e)}


def _put_file(container, path: str, content: bytes):
    """Write a single file into a container via put_archive."""
    filename = path.rsplit("/", 1)[-1]
    dirpath = path.rsplit("/", 1)[0] + "/"
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        info = tarfile.TarInfo(name=filename)
        info.size = len(content)
        tf.addfile(info, io.BytesIO(content))
    buf.seek(0)
    container.put_archive(dirpath, buf)


def _validate(xml: str) -> bool:
    return (
        "<rule " in xml and "</rule>" in xml
        and "<description>" in xml
        and "<script" not in xml
        and "<!ENTITY" not in xml
        and "<!DOCTYPE" not in xml
    )
