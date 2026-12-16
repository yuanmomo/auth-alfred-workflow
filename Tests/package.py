"""Check the workflow wiring as well as the Swift filter, without reading real accounts."""
import json
import plistlib
import subprocess
import tempfile
from pathlib import Path

root = Path(__file__).resolve().parents[1]
with tempfile.TemporaryDirectory(dir=root / "build") as directory:
    subprocess.check_call(["unzip", "-q", root / "Authenticator.alfredworkflow", "-d", directory])
    subprocess.check_call(["codesign", "--verify", "--strict", "Auth Scanner.app"], cwd=directory)
    signed = subprocess.check_output(
        ["codesign", "-d", "--entitlements", "-", "--xml", "Auth Scanner.app"], cwd=directory)
    assert plistlib.loads(signed).get("com.apple.security.device.camera") is True
    app_info = plistlib.loads((Path(directory) / "Auth Scanner.app/Contents/Info.plist").read_bytes())
    assert app_info.get("NSCameraUsageDescription")
    assert app_info.get("NSCameraUseContinuityCameraDeviceType") is True
    workflow = plistlib.loads((Path(directory) / "info.plist").read_bytes())
    version = (root / "VERSION").read_text().strip()
    assert workflow["version"] == app_info["CFBundleShortVersionString"] == version
    source, action = (node["config"] for node in workflow["objects"])
    assert source["keyword"] == "auth"
    for config in (source, action):
        assert config["scriptargtype"] == 1, "Alfred must pass the query as argv for $1"

    def run(script, query):
        return subprocess.check_output(
            ["/bin/bash", "-c", script, "alfred", query], cwd=directory,
            env={"PATH":"/usr/bin:/bin"}, text=True)

    for query, names in [("c", ["sync","add","remove","settings"]), ("c sync",["sync"]), ("C  se",["settings"])]:
        rows = json.loads(run(source["script"], query))["items"]
        assert [row["uid"] for row in rows[:len(names)]] == ["command-"+name for name in names]
        assert len(rows) == (5 if query == "c" else 1)
    dry_run = action["script"].replace("/usr/bin/open", "/bin/echo")
    assert run(dry_run, "sync").strip().endswith("--auth-action=sync")
    print(workflow["version"], "passed argv, command menu, action and signature checks")
