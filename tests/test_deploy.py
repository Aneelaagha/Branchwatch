"""Static checks on the deployment files: schema validity plus the security properties we promise."""
import re
from pathlib import Path

import kubernetes_validate
import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent / "deploy"
K8S = sorted(p for p in (ROOT / "k8s").glob("*.yaml") if p.name not in ("kustomization.yaml",))
DOCS = [(p.name, d) for p in K8S for d in yaml.safe_load_all(p.read_text()) if d]
VERSION = kubernetes_validate.latest_version()


@pytest.mark.parametrize("name,doc", DOCS, ids=[f"{n}:{d['kind']}/{d['metadata']['name']}" for n, d in DOCS])
def test_manifest_is_valid_kubernetes(name, doc):
    kubernetes_validate.validate(doc, VERSION, strict=True)


def pods():
    for _, d in DOCS:
        spec = d.get("spec", {})
        if d["kind"] in ("Deployment", "StatefulSet"):
            yield d["metadata"]["name"], spec["template"]["spec"]
        elif d["kind"] == "CronJob":
            yield d["metadata"]["name"], spec["jobTemplate"]["spec"]["template"]["spec"]


def test_every_workload_is_locked_down():
    for name, pod in pods():
        assert pod["securityContext"]["runAsNonRoot"] is True, name
        assert pod["securityContext"]["seccompProfile"]["type"] == "RuntimeDefault", name
        assert pod["automountServiceAccountToken"] is False, name
        for c in pod["containers"] + pod.get("initContainers", []):
            sc = c["securityContext"]
            assert sc["allowPrivilegeEscalation"] is False and sc["readOnlyRootFilesystem"] is True, (name, c["name"])
            assert sc["capabilities"]["drop"] == ["ALL"], (name, c["name"])
            assert "limits" in c["resources"] and "requests" in c["resources"], (name, c["name"])
            assert not c["image"].endswith(":latest"), (name, c["image"])


def test_long_running_services_have_all_three_probes():
    for name, pod in pods():
        if name in ("postgres", "branchwatch"):
            for c in pod["containers"]:
                assert {"startupProbe", "livenessProbe", "readinessProbe"} <= set(c), (name, c["name"])


def test_api_probes_split_liveness_from_readiness():
    api = next(p for n, p in pods() if n == "branchwatch")["containers"][0]
    assert api["livenessProbe"]["httpGet"]["path"] == "/healthz"       # never depends on the database
    assert api["readinessProbe"]["httpGet"]["path"] == "/readyz"


def test_rollout_is_zero_downtime_and_reversible():
    dep = next(d for _, d in DOCS if d["kind"] == "Deployment")
    assert dep["spec"]["strategy"]["rollingUpdate"]["maxUnavailable"] == 0
    assert dep["spec"]["revisionHistoryLimit"] >= 2
    assert dep["spec"]["replicas"] >= 2
    assert any(d["kind"] == "PodDisruptionBudget" for _, d in DOCS)


def test_storage_is_persistent():
    sts = next(d for _, d in DOCS if d["kind"] == "StatefulSet")
    assert sts["spec"]["volumeClaimTemplates"], "database needs a PVC"
    assert any(d["kind"] == "PersistentVolumeClaim" for _, d in DOCS), "backups need a PVC"


def test_rbac_is_least_privilege():
    roles = [d for _, d in DOCS if d["kind"] == "Role"]
    assert {r["metadata"]["name"] for r in roles} == {"branchwatch-viewer", "branchwatch-operator"}
    for role in roles:
        for rule in role["rules"]:
            assert "*" not in rule["verbs"] + rule["resources"] + rule.get("apiGroups", []), role["metadata"]["name"]
            assert "secrets" not in rule["resources"], "roles must not read secrets"
        if role["metadata"]["name"] == "branchwatch-viewer":
            assert not {"create", "update", "patch", "delete"} & {v for r in role["rules"] for v in r["verbs"]}
    assert all(d["kind"] != "ClusterRole" and d["kind"] != "ClusterRoleBinding" for _, d in DOCS)


def test_network_is_default_deny():
    policies = [d for _, d in DOCS if d["kind"] == "NetworkPolicy"]
    deny = next(p for p in policies if p["metadata"]["name"] == "default-deny")
    assert deny["spec"]["podSelector"] == {} and set(deny["spec"]["policyTypes"]) == {"Ingress", "Egress"}
    pg = next(p for p in policies if p["metadata"]["name"] == "postgres")
    allowed = {s["podSelector"]["matchLabels"]["app"] for r in pg["spec"]["ingress"] for s in r["from"]}
    assert allowed == {"branchwatch", "branchwatch-backup"}


def test_no_real_secret_is_committed():
    for p in (ROOT / "k8s").glob("*.yaml"):
        assert not (p.name != "secret.example.yaml" and "kind: Secret" in p.read_text()), p.name
    assert "CHANGE_ME" in (ROOT / "k8s" / "secret.example.yaml").read_text()


def test_zabbix_template_is_self_consistent():
    doc = yaml.safe_load((ROOT / "zabbix" / "branchwatch_template.yaml").read_text())["zabbix_export"]
    (tpl,) = doc["templates"]
    keys = {i["key"] for i in tpl["items"]}
    master = {i["key"] for i in tpl["items"] if i["type"] == "HTTP_AGENT"}
    uuids = [doc["groups"][0]["uuid"], tpl["uuid"]] + [x["uuid"] for x in tpl["items"] + tpl["triggers"]]
    assert all(re.fullmatch(r"[0-9a-f]{12}4[0-9a-f]{3}[89ab][0-9a-f]{15}", u) for u in uuids)
    assert len(uuids) == len(set(uuids))
    for item in tpl["items"]:
        if item["type"] == "DEPENDENT":
            assert item["master_item"]["key"] in master
    for trig in tpl["triggers"]:
        used = set(re.findall(r"/BranchWatch by HTTP/([\w.]+)", trig["expression"]))
        assert used and used <= keys, trig["name"]
    assert {"DISASTER"} <= {t["priority"] for t in tpl["triggers"]}
    assert "{$BRANCHWATCH.TOKEN}" in {m["macro"] for m in tpl["macros"]}
