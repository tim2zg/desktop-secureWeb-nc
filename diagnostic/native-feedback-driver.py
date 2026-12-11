import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import time
import xml.etree.ElementTree as ET

phase = os.environ["CFAPI_PHASE"]
root = Path(os.environ["GITHUB_WORKSPACE"]).resolve()
build = root / os.environ["CRAFT_TARGET"] / "build/nextcloud-client/work/build"
scratch = Path(os.environ["RUNNER_TEMP"])/"hydration-validation"
scratch.mkdir(exist_ok=True)
record = scratch/"applied.patch"
phase_state = scratch/(phase+".state")
prior_hash = phase_state.read_text().strip() if phase_state.exists() else ""
upstream_marker = scratch/("upstream-"+phase+".txt")
def output(key,value):
    with open(os.environ["GITHUB_OUTPUT"], "a",encoding="utf-8") as out:
        out.write(f"{key}={value}\n")
def notice(title,msg):
    msg=re.sub(r"https?://\S+|(?i:authorization|password|bearer|cookie)\s*[:=]?\s*\S+","[redacted]",msg).replace("%","%25").replace("\r","").replace("\n"," // ")
    print(f"::notice title={title}::{msg[:3300]}",flush=True)
def cache_home():
    s=(build/"CMakeCache.txt").read_text(errors="replace")
    m=re.search(r"^CMAKE_HOME_DIRECTORY:INTERNAL=(.+)$",s,re.M)
    if not m: raise RuntimeError("No configured CMake source root")
    return Path(m.group(1).strip()).resolve()
def names(diff):
    return set(Path(n.decode()) for n in re.findall(rb"^diff --git a/\S+ b/(\S+)$",diff,re.M))
def gp(patch,reverse=False):
    subprocess.run(["git","-c","core.autocrlf=false","apply","--ignore-space-change","--whitespace=nowarn",*(["--reverse"] if reverse else [])],cwd=root,input=patch,check=True)
source=cache_home()
def files():
    subprocess.run(["git","fetch","--quiet","--depth","1","--no-tags","https://github.com/tim2zg/desktop-secureWeb-nc.git","refs/heads/ci/read-windows-package"],cwd=root,check=True)
    def load(filename):
        return subprocess.check_output(["git","show",f"FETCH_HEAD:diagnostic/hydration-trial/{filename}.patch"],cwd=root)
    p=load("tests")
    if phase=="candidate":
        full=load("implementation")
        # This runner executes the separate upstream compatibility target explicitly.
        p+=full.split(b"diff --git a/test/CMakeLists.txt b/test/CMakeLists.txt\n",1)[0]
    return p
deadline=time.monotonic()+13*60
while True:
    patch=files()
    digest=hashlib.sha256(patch).hexdigest()
    if digest!=prior_hash: break
    if time.monotonic()>=deadline: raise RuntimeError("No revised "+phase+" patch was submitted")
    time.sleep(15)
phase_state.write_text(digest)
paths=names(patch)
if record.exists():
    old=record.read_bytes()
    paths |= names(old)
    gp(old,True)
gp(patch)
record.write_bytes(patch)
if source!=root:
    for path in paths:
        if (root/path).is_file():
            (source/path).parent.mkdir(exist_ok=True,parents=True)
            shutil.copy2(root/path,source/path)
        else: (source/path).unlink(missing_ok=True)
notice(phase+" sources",f"patch {digest[:16]}, CMake root {source}, checkout {root}")
vswhere=Path(os.environ["ProgramFiles(x86)"])/"Microsoft Visual Studio/Installer/vswhere.exe"
vs=subprocess.check_output([str(vswhere),"-latest","-products","*","-requires","Microsoft.VisualStudio.Component.VC.Tools.x86.x64","-property","installationPath"],text=True).strip()
bat=scratch/"incremental-build.cmd"
bat.write_text(f'@echo off\ncall "{vs}/VC/Auxiliary/Build/vcvars64.bat" >nul\nif errorlevel 1 exit /b 1\ncmake -S "{source}" -B "{build}"\nif errorlevel 1 exit /b 1\ncmake --build "{build}" --config Release --target SecureWebCfApiTest\nexit /b %errorlevel%\n')
log=scratch/(phase+"-build.log")
with log.open("wb") as stream:
    build_status=subprocess.run(["cmd","/d","/c",str(bat)],cwd=root,stdout=stream,stderr=subprocess.STDOUT,timeout=2400).returncode
if build_status:
    lines=log.read_text(errors="replace").splitlines()
    errors=[x for x in lines if re.search(r"error|failed|undefined|unresolved|mismatch|could not",x,re.I)]
    notice(phase+" compiler error"," | ".join((errors or lines[-8:])[:12]))
    output("result","compile_error")
    raise SystemExit(0)
base=scratch/phase
results=base.with_suffix(".xml")
txt=base.with_suffix(".txt")
results.unlink(missing_ok=True);txt.unlink(missing_ok=True)
target=build/"bin/SecureWebCfApiTest.exe"
try:
    result=subprocess.run([str(target),"-o",str(results)+",xml","-o",str(txt)+",txt","-v1"],cwd=target.parent,timeout=400).returncode
except subprocess.TimeoutExpired:
    result=124
incidents={}
infos=[]
try:
    suite=ET.parse(results).getroot()
    for fn in suite.findall("TestFunction"):
        if fn.get("name","") in ("initTestCase","cleanupTestCase"): continue
        for entry in fn.findall("Incident"):
            row=entry.findtext("DataTag") or fn.get("name")
            typ=entry.get("type","")
            incidents[row]=typ
            desc=entry.findtext("Description") or ""
            infos.append(f"{row}: {typ} {Path(entry.get('file') or '').name}:{entry.get('line')} {desc[:260]}")
except (ET.ParseError,FileNotFoundError):
    if txt.exists():
        for line in txt.read_text(errors="replace").splitlines():
            if re.search(r"FAIL!|QFATAL|^INFO\s*: .*entering|CFAPI|QWARN",line,re.I): infos.append(line[:180])
    infos=infos[-7:]
notice(phase+" native Qt reads",f"Exit {result}: "+" | ".join(infos))
wanted={"fresh","aligned","interrupted","changed"}
if phase=="candidate":
    accepted=result==0 and all(incidents.get(r)=="pass" for r in wanted)
else:
    accepted=result!=0 and any(incidents.get(r)=="fail" for r in wanted)
output("result","accepted" if accepted else "fixture_error")
