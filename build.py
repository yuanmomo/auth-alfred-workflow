import plistlib
import re
import subprocess
from pathlib import Path

root = Path(__file__).resolve().parent
version = (root / "VERSION").read_text().strip()
if not re.fullmatch(r"(?:0|[1-9][0-9]*)(?:[.](?:0|[1-9][0-9]*)){2}", version):
    raise SystemExit("VERSION must contain MAJOR.MINOR.PATCH")
stage = root / "build" / "Stage.noindex" / "Workflow"
app = stage / "Auth Scanner.app"
binary = app / "Contents/MacOS/Auth"
binary.parent.mkdir(parents=True, exist_ok=True)
bundle = "local.momo.alfred.auth"

def write(path, **values):
    path.write_bytes(plistlib.dumps(values))

write(app / "Contents/Info.plist", CFBundleName="Auth Scanner",
      CFBundleIdentifier=bundle+".scanner", CFBundleExecutable="Auth",
      CFBundlePackageType="APPL", CFBundleVersion="8", CFBundleShortVersionString=version,
      LSUIElement=True, LSMinimumSystemVersion="14.0",
      NSCameraUseContinuityCameraDeviceType=True,
      NSCameraUsageDescription="Scan Google Authenticator export codes locally.")

source = "25D959BD-509D-4123-B10D-666ED61FB931"
action = "C9F3033F-E84A-44B6-9CCC-08A064D7F612"
# Both scripts use $1. Alfred requires argv mode (1) for this.
def node(uid, kind, version, script, **options):
    return dict(uid=uid, type="alfred.workflow."+kind, version=version,
                config=dict(script=script, scriptargtype=1, type=0, escaping=0, scriptfile="", **options))

write(stage/"info.plist", name="Authenticator", bundleid=bundle, version=version,
      description="Search and copy local TOTP codes. Start with auth c sync or auth c add.",
      createdby="momo", readme=(root/"README.md").read_text(),
      objects=[node(source,"input.scriptfilter",3,'exec "./Auth Scanner.app/Contents/MacOS/Auth" list "$1"',
                    keyword="auth",argumenttype=1,withspace=True,alfredfiltersresults=False,
                    title="Authenticator",subtext="Search accounts or type auth c for commands",runningsubtext="Reading accounts…",
                    queuedelaymode=0,queuemode=1,queuedelayimmediatelyinitially=True),
               node(action,"action.script",2,'exec /usr/bin/open -gn "./Auth Scanner.app" --args "--auth-action=${auth_action:-$1}"',concurrently=True)],
      connections={source:[dict(destinationuid=action,modifiers=0,modifiersubtext="")]},
      uidata={source:dict(xpos=80,ypos=80),action:dict(xpos=330,ypos=80)})
run = subprocess.check_call
run(["swiftc","-O","-target","arm64-apple-macos14.0","-module-cache-path",root/"build/cache",
     *sorted((root/"Sources").glob("*.swift")),"-o",binary])
entitlements = root / "build" / "Scanner.entitlements"
write(entitlements, **{"com.apple.security.device.camera": True})
run(["codesign","--force","--options","runtime","--entitlements",entitlements,"--sign","-",app])
run(["codesign","--verify","--strict",app])
archive = root/"Authenticator.alfredworkflow"
archive.unlink(missing_ok=True)
# Include only generated files, even when reusing a local staging directory.
run(["zip", "-q", archive, "info.plist", "Auth Scanner.app/Contents/Info.plist",
     "Auth Scanner.app/Contents/MacOS/Auth",
     "Auth Scanner.app/Contents/_CodeSignature/CodeResources"], cwd=stage)
