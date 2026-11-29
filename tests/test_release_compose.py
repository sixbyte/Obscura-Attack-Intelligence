"""docker-compose.release.yml must stay identical to docker-compose.yml except for build/image."""
import os

import yaml

ROOT = os.path.join(os.path.dirname(__file__), "..")


def load(name):
    with open(os.path.join(ROOT, name), encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def test_release_compose_matches_dev():
    dev, rel = load("docker-compose.yml"), load("docker-compose.release.yml")
    assert set(dev["services"]) == set(rel["services"])
    for name, svc in dev["services"].items():
        r = dict(rel["services"][name])
        assert "build" not in r, name
        assert r.pop("image").startswith("${HP_IMAGE_PREFIX:-ghcr.io/sixbyte/obscura-attack-intelligence}-"), name
        d = {k: v for k, v in svc.items() if k not in ("build", "image")}
        assert d == r, name
    for key in ("volumes", "networks"):
        assert dev[key] == rel[key]


def test_release_images_match_workflow():
    wf = load(".github/workflows/docker-publish.yml")
    built = {m["name"] for m in wf["jobs"]["build"]["strategy"]["matrix"]["include"]}
    used = {s["image"].split("}-", 1)[1].split(":")[0] for s in load("docker-compose.release.yml")["services"].values()}
    assert used <= built
