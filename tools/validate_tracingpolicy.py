#!/usr/bin/env python3
"""Recette hors ligne : valide les TracingPolicy générées par le serveur contre
le schéma OpenAPI v3 du CRD Tetragon épinglé (upstream/tetragon), puis
contrôle des invariants que le schéma n'exprime pas.
Usage : validate_tracingpolicy.py policy1.yaml [policy2.yaml ...]"""
import pathlib, sys
import yaml, jsonschema

root = pathlib.Path(__file__).resolve().parent.parent
crd = yaml.safe_load((root / "upstream/tetragon/pkg/k8s/apis/cilium.io/client/crds/v1alpha1/cilium.io_tracingpolicies.yaml").read_text())
version = next(v for v in crd["spec"]["versions"] if v.get("served"))
schema = version["schema"]["openAPIV3Schema"]

def strip_k8s(s):
    """x-kubernetes-* keywords are not JSON Schema; int-or-string becomes a union."""
    if isinstance(s, dict):
        out = {}
        for k, v in s.items():
            if k.startswith("x-kubernetes-"):
                continue
            out[k] = strip_k8s(v)
        if s.get("x-kubernetes-int-or-string"):
            out.pop("type", None)
            out["anyOf"] = [{"type": "integer"}, {"type": "string"}]
        return out
    if isinstance(s, list):
        return [strip_k8s(x) for x in s]
    return s

schema = strip_k8s(schema)
validator = jsonschema.Draft7Validator(schema)
bad = 0
for f in sys.argv[1:]:
    doc = yaml.safe_load(pathlib.Path(f).read_text())
    errs = sorted(validator.iter_errors(doc), key=lambda e: list(e.path))
    problems = [f"{'/'.join(map(str, e.path))}: {e.message}" for e in errs]
    # invariants beyond the schema
    for i, kp in enumerate(doc["spec"].get("kprobes", [])):
        nargs = len(kp.get("args", []))
        for j, sel in enumerate(kp.get("selectors", [])):
            for m in sel.get("matchArgs", []):
                if m.get("index", 0) >= nargs:
                    problems.append(f"kprobes/{i}/selectors/{j}: matchArgs index {m['index']} sans argument déclaré")
                if m.get("operator") in ("Prefix", "Postfix", "Equal") and not m.get("values"):
                    problems.append(f"kprobes/{i}/selectors/{j}: opérateur {m['operator']} sans valeurs")
                for v in m.get("values", []):
                    if m.get("operator") == "Prefix" and len(v) > 255:
                        problems.append(f"kprobes/{i}: préfixe > 255 octets (limite des cartes LPM du capteur)")
            if len(sel.get("matchArgs", [])) > 5 or len(sel.get("matchActions", [])) > 3:
                problems.append(f"kprobes/{i}/selectors/{j}: trop d'éléments (limites eBPF)")
        if len(kp.get("selectors", [])) > 5:
            problems.append(f"kprobes/{i}: plus de 5 sélecteurs (limite du capteur)")
    print(f"{f} : {'conforme au CRD ' + version['name'] if not problems else str(len(problems)) + ' problème(s)'}")
    for p in problems:
        print("   -", p)
    bad += len(problems)
sys.exit(1 if bad else 0)
