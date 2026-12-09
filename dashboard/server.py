#!/usr/bin/env python3
"""
Supply Chain Guard - Live Security Dashboard
============================================
Pure Python standard library: nothing to install.

  python3 dashboard/server.py            # live mode (real cluster, registry, GitHub)
  python3 dashboard/server.py --mock     # rehearsal mode (simulated data)

Optional:  export GITHUB_TOKEN=<your PAT>  -> faster pipeline refresh and the
           "run pipeline" buttons (needs repo + workflow scopes).

Security notes:
  * binds to 127.0.0.1 only (not reachable from the network)
  * POST requests require a custom header + a localhost Host header (blocks CSRF / DNS rebinding)
  * scenario buttons run ONLY a fixed allow-list of commands, never user input
"""
import argparse
import base64
import json
import os
import random
import re
import shutil
import subprocess
import threading
import time
import urllib.error
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DASH = Path(__file__).resolve().parent
EVENTS_FILE = DASH / ".events.jsonl"
STATE_FILE = DASH / ".state.json"
UA = "supply-chain-guard-dashboard"
ISSUER = "https://token.actions.githubusercontent.com"
WORKFLOW_FILE = "secure-build.yml"

LOCK = threading.Lock()
CACHE = {}
JOBS = {}
ARGS = None
GH_REPO = None
IMAGE_REPO = None
GH_TOKEN = os.environ.get("GITHUB_TOKEN", "").strip()


# ----------------------------------------------------------------- helpers
def load_config():
    gh, img = None, None
    try:
        dep = (ROOT / "k8s" / "deployment.yaml").read_text()
        m = re.search(r"image:\s*ghcr\.io/(\S+?):stable", dep)
        img = m.group(1) if m else None
        pol = (ROOT / "policies" / "01-verify-signature-and-sbom.yaml").read_text()
        m = re.search(r'subject:\s*"https://github\.com/([^/]+/[^/]+)/\.github', pol)
        gh = m.group(1) if m else None
    except OSError:
        pass
    if img and "__" in img:
        img = None
    if gh and "__" in gh:
        gh = None
    return gh, img


def identity():
    return f"https://github.com/{GH_REPO}/.github/workflows/{WORKFLOW_FILE}@refs/heads/main"


def run(cmd, timeout=60):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, cwd=ROOT)
        return p.returncode, p.stdout, p.stderr
    except FileNotFoundError:
        return 127, "", f"command not found: {cmd[0]}"
    except subprocess.TimeoutExpired:
        return 124, "", f"timeout after {timeout}s: {' '.join(cmd)}"


def tail(text, n=900):
    text = (text or "").strip()
    return text if len(text) <= n else "…" + text[-n:]


def cached(key, ttl, fn):
    now = time.time()
    with LOCK:
        hit = CACHE.get(key)
        if hit and now - hit[0] < ttl:
            return hit[1]
    val = fn()
    with LOCK:
        CACHE[key] = (time.time(), val)
    return val


def invalidate(*keys):
    with LOCK:
        for k in keys:
            CACHE.pop(k, None)


def load_state():
    try:
        return json.loads(STATE_FILE.read_text())
    except (OSError, ValueError):
        return {}


def save_state(st):
    try:
        STATE_FILE.write_text(json.dumps(st))
    except OSError:
        pass


# ----------------------------------------------------------------- events
def parse_admission(text):
    """Turn a Kyverno denial message into structured policy/rule/message items."""
    out = []
    if "denied the request" not in (text or ""):
        return out
    started, cur = False, None
    for ln in text.splitlines():
        if "blocked due to the following policies" in ln:
            started = True
            continue
        if not started:
            continue
        m = re.match(r"^([A-Za-z0-9][\w\-.]*):\s*$", ln)
        if m:
            cur = {"policy": m.group(1), "rules": []}
            out.append(cur)
            continue
        m = re.match(r"^\s+([\w\-.]+):\s*(.*)$", ln)
        if m and cur is not None:
            cur["rules"].append({"rule": m.group(1), "message": m.group(2).strip().strip("'")})
    if not out:
        out.append({"policy": "kyverno", "rules": [{"rule": "admission", "message": tail(text, 400)}]})
    return out


def decide(rc, output):
    if "denied the request" in (output or ""):
        return "blocked"
    return "allowed" if rc == 0 else "error"


def add_event(scenario, image, decision, output, source="dashboard"):
    ev = {
        "id": uuid.uuid4().hex[:10],
        "ts": time.time(),
        "source": source,
        "scenario": scenario,
        "image": image,
        "decision": decision,
        "output": tail(output, 4000),
    }
    with LOCK:
        with EVENTS_FILE.open("a", encoding="utf-8") as f:
            f.write(json.dumps(ev, ensure_ascii=False) + "\n")
    return ev


def read_events(limit=80):
    items = []
    try:
        with EVENTS_FILE.open(encoding="utf-8") as f:
            for ln in f:
                ln = ln.strip()
                if not ln:
                    continue
                try:
                    items.append(json.loads(ln))
                except ValueError:
                    continue
    except OSError:
        pass
    for ev in items:
        ev["blocks"] = parse_admission(ev.get("output", "")) if ev.get("decision") == "blocked" else []
    return items[-limit:][::-1]


# ----------------------------------------------------------------- cluster
def cluster_status():
    if ARGS.mock:
        return MOCK.cluster()
    out = {"ok": False, "kyverno": None, "policies": [], "pods": [], "error": None}
    rc, so, se = run(["kubectl", "get", "nodes", "-o", "json"], timeout=10)
    if rc != 0:
        out["error"] = tail(se or so, 300)
        return out
    nodes = json.loads(so).get("items", [])
    out["ok"] = True
    out["nodes"] = len(nodes)
    if nodes:
        out["k8s_version"] = nodes[0].get("status", {}).get("nodeInfo", {}).get("kubeletVersion")

    rc, so, _ = run(["kubectl", "-n", "kyverno", "get", "deploy", "-o", "json"], timeout=10)
    if rc == 0:
        for d in json.loads(so).get("items", []):
            name = d["metadata"]["name"]
            if "admission" in name:
                img = d["spec"]["template"]["spec"]["containers"][0]["image"]
                out["kyverno"] = {
                    "version": img.split(":")[-1],
                    "ready": (d.get("status", {}).get("readyReplicas") or 0) > 0,
                }

    rc, so, _ = run(["kubectl", "get", "clusterpolicy", "-o", "json"], timeout=10)
    if rc == 0:
        for p in json.loads(so).get("items", []):
            conds = p.get("status", {}).get("conditions", [])
            ready = any(c.get("type") == "Ready" and c.get("status") == "True" for c in conds)
            out["policies"].append({"name": p["metadata"]["name"], "ready": ready})

    rc, so, _ = run(["kubectl", "-n", "demo", "get", "pods", "-o", "json"], timeout=10)
    if rc == 0:
        for p in json.loads(so).get("items", []):
            cs = p.get("status", {}).get("containerStatuses", []) or []
            out["pods"].append({
                "name": p["metadata"]["name"],
                "phase": p.get("status", {}).get("phase"),
                "image": p["spec"]["containers"][0]["image"],
                "ready": bool(cs) and all(c.get("ready") for c in cs),
            })
    return out


# ----------------------------------------------------------------- registry & signatures
ACCEPT = ", ".join([
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.docker.distribution.manifest.v2+json",
    "application/vnd.oci.image.manifest.v1+json",
])


def registry_digest(repo, ref):
    try:
        tok_url = f"https://ghcr.io/token?scope=repository:{repo}:pull&service=ghcr.io"
        with urllib.request.urlopen(urllib.request.Request(tok_url, headers={"User-Agent": UA}), timeout=10) as r:
            token = json.loads(r.read())["token"]
        req = urllib.request.Request(
            f"https://ghcr.io/v2/{repo}/manifests/{ref}", method="HEAD",
            headers={"Authorization": f"Bearer {token}", "Accept": ACCEPT, "User-Agent": UA})
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.headers.get("Docker-Content-Digest")
    except Exception:
        return None


def image_check():
    if ARGS.mock:
        return MOCK.image()
    ref = f"ghcr.io/{IMAGE_REPO}:stable"
    out = {"ref": ref, "tag_digest": None, "cosign": bool(shutil.which("cosign")),
           "verify": None, "sbom": None, "signature_object": None, "tampered": False,
           "identity": identity(), "issuer": ISSUER, "checked_at": time.time()}
    out["tag_digest"] = registry_digest(IMAGE_REPO, "stable")
    st = load_state()

    if out["cosign"]:
        rc, so, se = run(["cosign", "verify", ref, "--certificate-identity", identity(),
                          "--certificate-oidc-issuer", ISSUER], timeout=90)
        if rc == 0:
            try:
                item = json.loads(so)[0]
            except (ValueError, IndexError):
                item = {}
            opt = item.get("optional") or {}
            payload = (opt.get("Bundle") or {}).get("Payload") or {}
            digest = ((item.get("critical") or {}).get("image") or {}).get("docker-manifest-digest")
            out["verify"] = {
                "ok": True, "digest": digest,
                "identity": opt.get("Subject") or identity(),
                "issuer": opt.get("Issuer") or ISSUER,
                "log_index": payload.get("logIndex"),
                "integrated_time": payload.get("integratedTime"),
                "workflow_sha": opt.get("githubWorkflowSha"),
                "trigger": opt.get("githubWorkflowTrigger"),
            }
            if digest:
                st["last_good_digest"] = digest
                save_state(st)
        else:
            out["verify"] = {"ok": False, "error": tail(se or so, 500)}

        rc, so, se = run(["cosign", "verify-attestation", ref, "--type", "spdxjson",
                          "--certificate-identity", identity(), "--certificate-oidc-issuer", ISSUER], timeout=90)
        if rc == 0:
            try:
                env = json.loads(so.strip().splitlines()[0])
                stmt = json.loads(base64.b64decode(env["payload"]))
                pred = stmt.get("predicate") or {}
                pkgs = pred.get("packages") or []
                names = []
                for p in pkgs:
                    n = p.get("name")
                    if n and not n.startswith("/"):
                        names.append((n + " " + (p.get("versionInfo") or "")).strip())
                out["sbom"] = {"ok": True, "spdx": pred.get("spdxVersion"), "count": len(pkgs),
                               "packages": names[:30],
                               "creators": (pred.get("creationInfo") or {}).get("creators", [])}
            except Exception as e:  # noqa: BLE001
                out["sbom"] = {"ok": False, "error": f"could not parse attestation: {e}"}
        else:
            out["sbom"] = {"ok": False, "error": tail(se or so, 500)}
    elif out["tag_digest"]:
        sig_tag = out["tag_digest"].replace(":", "-") + ".sig"
        out["signature_object"] = registry_digest(IMAGE_REPO, sig_tag) is not None

    good = st.get("last_good_digest")
    out["last_good_digest"] = good
    if out["verify"] and not out["verify"]["ok"] and good and out["tag_digest"] and out["tag_digest"] != good:
        out["tampered"] = True
    return out


# ----------------------------------------------------------------- GitHub pipeline
STAGE_MATCH = [
    ("build", "Build image"),
    ("sbom", "Generate SBOM"),
    ("scan", "Scan for vulnerabilities"),
    ("push", "Push image"),
    ("sign", "Sign image"),
    ("attest", "Attest SBOM"),
]
STEP_CACHE = {}


def gh_api(path, method="GET", body=None):
    headers = {"Accept": "application/vnd.github+json", "User-Agent": UA,
               "X-GitHub-Api-Version": "2022-11-28"}
    if GH_TOKEN:
        headers["Authorization"] = f"Bearer {GH_TOKEN}"
    data = json.dumps(body).encode() if body is not None else None
    if data:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request("https://api.github.com" + path, data=data, method=method, headers=headers)
    with urllib.request.urlopen(req, timeout=15) as r:
        raw = r.read()
        return r.status, (json.loads(raw) if raw else None)


def step_state(step):
    c, s = step.get("conclusion"), step.get("status")
    if c == "success":
        return "ok"
    if c == "failure":
        return "fail"
    if c in ("skipped", "cancelled"):
        return "skip"
    if s == "in_progress":
        return "run"
    return "wait"


def run_stages(run_id, status):
    key = (run_id, status)
    if key in STEP_CACHE and status == "completed":
        return STEP_CACHE[key]
    _, data = gh_api(f"/repos/{GH_REPO}/actions/runs/{run_id}/jobs")
    steps = []
    for job in (data or {}).get("jobs", []):
        steps.extend(job.get("steps", []))
    stages, failed = {}, None
    for k, prefix in STAGE_MATCH:
        st = next((s for s in steps if s.get("name", "").startswith(prefix)), None)
        stages[k] = step_state(st) if st else "wait"
    for s in steps:
        if s.get("conclusion") == "failure":
            failed = s.get("name")
            break
    res = {"stages": stages, "failed_step": failed}
    STEP_CACHE[key] = res
    return res


def pipeline():
    if ARGS.mock:
        return MOCK.pipeline()
    if not GH_REPO:
        return {"ok": False, "error": "repo not configured"}
    try:
        _, data = gh_api(f"/repos/{GH_REPO}/actions/workflows/{WORKFLOW_FILE}/runs?per_page=6")
    except urllib.error.HTTPError as e:
        return {"ok": False, "error": f"GitHub API {e.code}", "can_dispatch": bool(GH_TOKEN)}
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "error": str(e), "can_dispatch": bool(GH_TOKEN)}
    runs = []
    for i, r in enumerate((data or {}).get("workflow_runs", [])):
        item = {"id": r["id"], "number": r.get("run_number"), "title": r.get("display_title"),
                "event": r.get("event"), "status": r.get("status"), "conclusion": r.get("conclusion"),
                "created_at": r.get("created_at"), "url": r.get("html_url"),
                "sha": (r.get("head_sha") or "")[:7]}
        if i == 0 or item["conclusion"] == "failure":
            try:
                item.update(run_stages(item["id"], item["status"]))
            except Exception:  # noqa: BLE001
                pass
        runs.append(item)
    return {"ok": True, "runs": runs, "can_dispatch": bool(GH_TOKEN),
            "repo_url": f"https://github.com/{GH_REPO}"}


def dispatch(dockerfile):
    if dockerfile not in ("Dockerfile", "demo/Dockerfile.vulnerable"):
        return False, "invalid dockerfile"
    if ARGS.mock:
        MOCK.dispatch(dockerfile)
        return True, "ok"
    if not GH_TOKEN:
        return False, "GITHUB_TOKEN not set"
    try:
        gh_api(f"/repos/{GH_REPO}/actions/workflows/{WORKFLOW_FILE}/dispatches", "POST",
               {"ref": "main", "inputs": {"dockerfile": dockerfile}})
        invalidate("pipeline")
        return True, "ok"
    except urllib.error.HTTPError as e:
        return False, f"GitHub API {e.code}"
    except Exception as e:  # noqa: BLE001
        return False, str(e)


# ----------------------------------------------------------------- scenarios
SCENARIOS = {
    "official":  "تشغيل الصورة الرسمية",
    "untrusted": "صورة من مخزن غريب",
    "latest":    "صورة باسم متغير",
    "tampered":  "تشغيل التاگ الموثوق بعد الهجوم",
    "attacker":  "المهاجم يرفع صورة معدّلة",
}


def new_job(name):
    jid = uuid.uuid4().hex[:8]
    JOBS[jid] = {"id": jid, "name": name, "status": "running", "log": [], "started": time.time()}
    return JOBS[jid]


def job_log(job, line):
    job["log"].append(line.rstrip("\n"))
    job["log"] = job["log"][-400:]


def kube_try_run(pod, image):
    run(["kubectl", "-n", "demo", "delete", "pod", pod, "--ignore-not-found", "--wait=false"], timeout=30)
    rc, so, se = run(["kubectl", "-n", "demo", "run", pod, f"--image={image}", "--restart=Never"], timeout=90)
    out = (so + "\n" + se).strip()
    if rc == 0:  # tidy up: we only wanted the admission decision
        threading.Timer(8, lambda: run(["kubectl", "-n", "demo", "delete", "pod", pod,
                                        "--ignore-not-found", "--wait=false"], timeout=30)).start()
    return rc, out


def run_scenario(name, job):
    img = f"ghcr.io/{IMAGE_REPO}"
    try:
        if ARGS.mock:
            MOCK.scenario(name, job)
        elif name == "official":
            outs, rc = [], 0
            for cmd, t in ([["kubectl", "apply", "-f", "k8s/deployment.yaml"], 60],
                           [["kubectl", "-n", "demo", "rollout", "restart", "deploy/secure-app"], 60],
                           [["kubectl", "-n", "demo", "rollout", "status", "deploy/secure-app", "--timeout=90s"], 100]):
                job_log(job, "$ " + " ".join(cmd))
                rc, so, se = run(cmd, timeout=t)
                o = (so + "\n" + se).strip()
                outs.append(o)
                job_log(job, o)
                if rc != 0:
                    break
            out = "\n".join(outs)
            add_event(name, f"{img}:stable", decide(rc, out), out)
        elif name in ("untrusted", "latest", "tampered"):
            image = {"untrusted": "docker.io/library/nginx:1.27",
                     "latest": "docker.io/library/nginx:latest",
                     "tampered": f"{img}:stable"}[name]
            job_log(job, f"$ kubectl -n demo run {name}-image --image={image}")
            rc, out = kube_try_run(f"{name}-image", image)
            job_log(job, out)
            add_event(name, image, decide(rc, out), out)
        elif name == "attacker":
            cmd = ["bash", "demo/attacker-push.sh", GH_REPO]
            job_log(job, "$ " + " ".join(cmd))
            p = subprocess.Popen(cmd, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            for line in p.stdout:
                job_log(job, line)
            rc = p.wait()
            add_event(name, f"{img}:stable", "pushed" if rc == 0 else "error", "\n".join(job["log"][-30:]))
            invalidate("image")
        job["status"] = "done"
    except Exception as e:  # noqa: BLE001
        job_log(job, f"ERROR: {e}")
        job["status"] = "failed"


# ----------------------------------------------------------------- mock (rehearsal) mode
class Mock:
    def __init__(self):
        self.tampered = False
        self.good = "sha256:" + "7f3c9a1e5b2d8c4f6a0e9d7b3c1f5a8e2d4b6c9a0f1e3d5c7b9a2e4f6d8c0b1a"
        self.bad = "sha256:" + "d41d8cd98f00b204e9800998ecf8427e13a9c5b7f2e6d0c4a8b1f3e5d7c9a2b4"
        now = time.time()
        self.runs = [
            {"t": now - 1500, "file": "Dockerfile", "dur": 0},
            {"t": now - 5200, "file": "demo/Dockerfile.vulnerable", "dur": 0},
            {"t": now - 9100, "file": "Dockerfile", "dur": 0},
        ]
        self.n = 14

    def cluster(self):
        pods = [{"name": "secure-app-6d8f7c9b5-x2k4p", "phase": "Running", "ready": True,
                 "image": f"ghcr.io/{IMAGE_REPO}:stable@{self.good}"}]
        return {"ok": True, "nodes": 1, "k8s_version": "v1.31.0",
                "kyverno": {"version": "v1.13.4", "ready": True},
                "policies": [{"name": n, "ready": True} for n in
                             ("verify-signature-and-sbom", "restrict-image-registries", "disallow-latest-tag")],
                "pods": pods}

    def image(self):
        base = {"ref": f"ghcr.io/{IMAGE_REPO}:stable", "cosign": True, "identity": identity(), "issuer": ISSUER,
                "checked_at": time.time(), "last_good_digest": self.good, "signature_object": None}
        sbom = {"ok": True, "spdx": "SPDX-2.3", "count": 7, "creators": ["Tool: syft-1.18.1"],
                "packages": ["stdlib go1.23.4", "supplychain-demo (devel)", "base-files 12.4+deb12u8",
                             "netbase 6.4", "tzdata 2024a-0+deb12u1", "ca-certificates 20230311",
                             "media-types 10.0.0"]}
        if self.tampered:
            return {**base, "tag_digest": self.bad, "tampered": True, "sbom": {"ok": False, "error": "no matching attestations"},
                    "verify": {"ok": False, "error": "Error: no matching signatures:\nnone of the expected identities matched what was in the certificate"}}
        return {**base, "tag_digest": self.good, "tampered": False, "sbom": sbom,
                "verify": {"ok": True, "digest": self.good, "identity": identity(), "issuer": ISSUER,
                           "log_index": 158204417, "integrated_time": int(time.time() - 1400),
                           "workflow_sha": "a1b2c3d4e5f6", "trigger": "push"}}

    def pipeline(self):
        out, now = [], time.time()
        for i, r in enumerate(sorted(self.runs, key=lambda x: -x["t"])):
            vuln = r["file"] != "Dockerfile"
            el = now - r["t"]
            keys = [k for k, _ in STAGE_MATCH]
            stages, failed, status, concl = {}, None, "completed", "success"
            progress = int(el / 2.5)
            for idx, k in enumerate(keys):
                if vuln and k == "scan" and progress > idx:
                    stages[k] = "fail"
                    failed = "Scan for vulnerabilities (Grype)"
                elif vuln and failed:
                    stages[k] = "skip"
                elif progress > idx:
                    stages[k] = "ok"
                elif progress == idx:
                    stages[k] = "run"
                else:
                    stages[k] = "wait"
            if any(v in ("run", "wait") for v in stages.values()) and not failed:
                status, concl = "in_progress", None
            elif failed:
                concl = "failure"
            if r.get("restore") and status == "completed" and concl == "success":
                self.tampered = False
            self.n = max(self.n, 14 + len(self.runs))
            out.append({"id": int(r["t"]), "number": 14 + len(self.runs) - i, "status": status, "conclusion": concl,
                        "title": "Vulnerable base image demo" if vuln else "Secure supply chain project",
                        "event": "workflow_dispatch" if vuln or r.get("restore") else "push",
                        "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(r["t"])),
                        "url": f"https://github.com/{GH_REPO}/actions", "sha": "a1b2c3d",
                        "stages": stages, "failed_step": failed})
        return {"ok": True, "runs": out, "can_dispatch": True, "repo_url": f"https://github.com/{GH_REPO}"}

    def dispatch(self, f):
        self.runs.append({"t": time.time(), "file": f, "restore": f == "Dockerfile"})

    def scenario(self, name, job):
        img = f"ghcr.io/{IMAGE_REPO}"
        deny = ('Error from server: admission webhook "{hook}" denied the request: \n\n'
                "resource Pod/demo/{pod} was blocked due to the following policies \n\n{body}")
        time.sleep(random.uniform(0.8, 1.6))
        if name == "attacker":
            for ln in ["😈 Attacker: building a tampered image (build=HACKED)...",
                       "#1 [internal] load build definition from Dockerfile", "#5 [build 4/4] RUN go build ...",
                       "#8 exporting to image  done", f"😈 Attacker: overwriting the trusted tag {img}:stable ...",
                       "stable: digest: " + self.bad + " size: 1159", "Tampered image pushed."]:
                job_log(job, ln)
                time.sleep(0.6)
            self.tampered = True
            add_event(name, f"{img}:stable", "pushed", "\n".join(job["log"]))
        elif name == "untrusted":
            body = ("restrict-image-registries:\n  only-trusted-registry: 'validation error: BLOCKED: images are allowed "
                    f"only from ghcr.io/{IMAGE_REPO}. rule only-trusted-registry failed at path /spec/containers/0/image/'")
            out = deny.format(hook="validate.kyverno.svc-fail", pod="untrusted-image", body=body)
            job_log(job, out)
            add_event(name, "docker.io/library/nginx:1.27", "blocked", out)
        elif name == "latest":
            body = ("disallow-latest-tag:\n  block-latest: 'validation error: BLOCKED: the mutable ''latest'' tag is not "
                    "allowed. rule block-latest failed at path /spec/containers/0/image/'\n"
                    "restrict-image-registries:\n  only-trusted-registry: 'validation error: BLOCKED: images are allowed "
                    f"only from ghcr.io/{IMAGE_REPO}. rule only-trusted-registry failed at path /spec/containers/0/image/'")
            out = deny.format(hook="validate.kyverno.svc-fail", pod="latest-tag", body=body)
            job_log(job, out)
            add_event(name, "docker.io/library/nginx:latest", "blocked", out)
        elif name in ("tampered", "official"):
            pod = "tampered-image" if name == "tampered" else "secure-app-6d8f7c9b5-q9w8e"
            if self.tampered:
                body = ("verify-signature-and-sbom:\n  signed-by-our-pipeline: 'failed to verify image "
                        f"{img}:stable: .attestors[0].entries[0].keyless: no matching signatures: none of the "
                        "expected identities matched what was in the certificate'")
                out = deny.format(hook="mutate.kyverno.svc-fail", pod=pod, body=body)
                add_event(name, f"{img}:stable", "blocked", out)
            else:
                out = ("pod/tampered-image created" if name == "tampered" else
                       "deployment.apps/secure-app configured\ndeployment.apps/secure-app restarted\n"
                       'deployment "secure-app" successfully rolled out')
                add_event(name, f"{img}:stable", "allowed", out)
            job_log(job, out)


MOCK = Mock()


# ----------------------------------------------------------------- background refresher
def refresher():
    while True:
        try:
            cached("image", 0, image_check)
        except Exception:  # noqa: BLE001
            pass
        time.sleep(20 if not ARGS.mock else 3)


def pipeline_ttl():
    if ARGS.mock:
        return 1
    return 12 if GH_TOKEN else 75


# ----------------------------------------------------------------- HTTP
class Handler(BaseHTTPRequestHandler):
    server_version = "SupplyChainGuard/1.0"

    def log_message(self, fmt, *a):  # quieter console
        if ARGS.verbose:
            super().log_message(fmt, *a)

    def _json(self, obj, code=200):
        body = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _host_ok(self):
        host = (self.headers.get("Host") or "").split(":")[0]
        return host in ("127.0.0.1", "localhost")

    def do_GET(self):
        if not self._host_ok():
            return self._json({"error": "forbidden host"}, 403)
        p = self.path.split("?")[0]
        if p in ("/", "/index.html"):
            body = (DASH / "index.html").read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif p == "/api/config":
            self._json({"gh_repo": GH_REPO, "image": f"ghcr.io/{IMAGE_REPO}" if IMAGE_REPO else None,
                        "mock": ARGS.mock, "has_token": bool(GH_TOKEN) or ARGS.mock,
                        "identity": identity(), "issuer": ISSUER, "scenarios": SCENARIOS})
        elif p == "/api/status":
            self._json(cached("status", 3, cluster_status))
        elif p == "/api/image":
            val = CACHE.get("image")
            self._json(val[1] if val else {"loading": True})
        elif p == "/api/pipeline":
            self._json(cached("pipeline", pipeline_ttl(), pipeline))
        elif p == "/api/events":
            self._json(read_events())
        elif p.startswith("/api/jobs/"):
            job = JOBS.get(p.rsplit("/", 1)[-1])
            self._json(job or {"error": "not found"}, 200 if job else 404)
        else:
            self._json({"error": "not found"}, 404)

    def do_POST(self):
        if not self._host_ok() or self.headers.get("X-SCG") != "1":
            return self._json({"error": "forbidden"}, 403)
        length = int(self.headers.get("Content-Length") or 0)
        try:
            body = json.loads(self.rfile.read(length) or b"{}")
        except ValueError:
            body = {}
        p = self.path.split("?")[0]
        if p.startswith("/api/scenario/"):
            name = p.rsplit("/", 1)[-1]
            if name not in SCENARIOS:
                return self._json({"error": "unknown scenario"}, 400)
            job = new_job(name)
            threading.Thread(target=run_scenario, args=(name, job), daemon=True).start()
            self._json({"job": job["id"]})
        elif p == "/api/pipeline/dispatch":
            ok, msg = dispatch(body.get("dockerfile", "Dockerfile"))
            self._json({"ok": ok, "message": msg}, 200 if ok else 400)
        elif p == "/api/refresh":
            invalidate("status", "pipeline")
            threading.Thread(target=lambda: cached("image", 0, image_check), daemon=True).start()
            self._json({"ok": True})
        elif p == "/api/events/clear":
            with LOCK:
                try:
                    EVENTS_FILE.unlink()
                except OSError:
                    pass
            self._json({"ok": True})
        else:
            self._json({"error": "not found"}, 404)


def main():
    global ARGS, GH_REPO, IMAGE_REPO
    ap = argparse.ArgumentParser(description="Supply Chain Guard dashboard")
    ap.add_argument("--port", type=int, default=8088)
    ap.add_argument("--mock", action="store_true", help="rehearsal mode with simulated data")
    ap.add_argument("--verbose", action="store_true")
    ARGS = ap.parse_args()

    GH_REPO, IMAGE_REPO = load_config()
    if ARGS.mock:
        GH_REPO = GH_REPO or "student/supply-chain-guard"
        IMAGE_REPO = IMAGE_REPO or GH_REPO.lower()
        try:
            EVENTS_FILE.unlink()
        except OSError:
            pass
    elif not (GH_REPO and IMAGE_REPO):
        print("Project not configured. Run first:  ./scripts/configure.sh <owner>/<repo>")
        print("Or try the rehearsal mode:          python3 dashboard/server.py --mock")
        raise SystemExit(1)

    for tool in ("kubectl", "cosign", "docker"):
        if not ARGS.mock and not shutil.which(tool):
            print(f"  ! '{tool}' not found in PATH - related panels will show an error")

    threading.Thread(target=refresher, daemon=True).start()
    srv = ThreadingHTTPServer(("127.0.0.1", ARGS.port), Handler)
    mode = "MOCK (rehearsal)" if ARGS.mock else "LIVE"
    print(f"\n  🛡️  Supply Chain Guard dashboard [{mode}]")
    print(f"     repo : {GH_REPO}\n     image: ghcr.io/{IMAGE_REPO}")
    print(f"     open : http://127.0.0.1:{ARGS.port}\n")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nbye")


if __name__ == "__main__":
    main()
