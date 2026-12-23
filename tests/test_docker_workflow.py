"""Security checks for the Docker build and publish workflow."""

from pathlib import Path

import yaml

_WORKFLOWS = Path(__file__).resolve().parents[1] / ".github" / "workflows"


def _jobs(name="docker.yml"):
    """Load the jobs of one workflow from the repository document."""
    return yaml.safe_load((_WORKFLOWS / name).read_text(encoding="utf-8"))["jobs"]


def _step(job, action):
    """Return the inputs of the step that uses *action*."""
    return next(step for step in job["steps"] if step.get("uses", "").startswith(f"{action}@"))["with"]


def test_pull_request_image_build_has_no_package_write_permission():
    """A pull request can build untrusted code, so its token must be read-only."""
    jobs = _jobs()
    job = jobs["build-images"]

    assert job["if"] == "github.event_name == 'pull_request'"
    assert job["permissions"] == {"contents": "read"}
    build = next(step for step in job["steps"] if step.get("uses", "").startswith("docker/build-push-action@"))
    assert build["with"]["push"] is False


def test_package_publish_job_runs_only_for_trusted_events():
    """Only non-pull-request events may receive package write access and push images."""
    job = _jobs()["publish-images"]

    assert job["if"] == "github.event_name != 'pull_request'"
    assert job["permissions"] == {"contents": "read", "packages": "write"}
    login = next(step for step in job["steps"] if step.get("uses", "").startswith("docker/login-action@"))
    assert "if" not in login
    build = next(step for step in job["steps"] if step.get("uses", "").startswith("docker/build-push-action@"))
    assert build["with"]["push"] is True


def test_images_are_scanned_before_they_are_built_for_publishing():
    """A fixable HIGH or CRITICAL vulnerability must stop the publish job."""
    jobs = _jobs()
    build = _step(jobs["smoke-test"], "docker/build-push-action")
    scan = _step(jobs["smoke-test"], "aquasecurity/trivy-action")

    assert scan["image-ref"] == build["tags"]
    assert scan["exit-code"] == "1"
    assert "cache-from" not in build, "a cached layer hides packages that the published image has"
    assert jobs["publish-images"]["needs"] == "smoke-test"


def test_weekly_rebuild_covers_main_and_the_latest_release():
    """Both sets of tags are rebuilt, and a release rebuild never takes over latest."""
    jobs = _jobs("docker-rebuild.yml")

    for name in ("main", "release"):
        assert jobs[name]["uses"] == "$/.github/workflows/docker.yml"
        assert jobs[name]["if"] == "github.ref == 'refs/heads/main'"
    assert "with" not in jobs["main"]
    assert jobs["release"]["with"] == {"tag": "${{ needs.find-release.outputs.tag }}"}

    meta = _step(_jobs()["publish-images"], "docker/metadata-action")
    assert meta["flavor"] == "latest=false"
    assert "type=raw,value=latest,enable=${{ !inputs.tag && github.ref == 'refs/heads/main' }}" in meta["tags"]
