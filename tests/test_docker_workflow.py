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


def _run(job, name):
    """Return the shell script of the step called *name*."""
    return next(step["run"] for step in job["steps"] if step["name"] == name)


def test_image_build_has_no_package_write_permission():
    """A pull request can build untrusted code, so the build token must be read-only."""
    job = _jobs()["build-images"]

    assert job["permissions"] == {"contents": "read"}
    assert "push" not in _step(job, "docker/build-push-action")


def test_package_publish_job_runs_only_for_trusted_events():
    """Only non-pull-request events may receive package write access and push images."""
    job = _jobs()["publish-images"]

    assert job["if"] == "github.event_name != 'pull_request'"
    assert job["permissions"] == {"contents": "read", "packages": "write"}
    login = next(step for step in job["steps"] if step.get("uses", "").startswith("docker/login-action@"))
    assert "if" not in login


def test_every_published_architecture_is_scanned():
    """A fixable HIGH or CRITICAL vulnerability on any platform must stop the publish job."""
    jobs = _jobs()
    build = jobs["build-images"]
    platforms = _step(build, "docker/build-push-action")["platforms"].split(",")
    scans = [step["with"] for step in build["steps"] if step.get("uses", "").startswith("aquasecurity/trivy-action@")]

    assert {scan["image-ref"] for scan in scans} == {f"nb-dt-import:{p.removeprefix('linux/')}" for p in platforms}
    assert all(scan["exit-code"] == "1" for scan in scans)
    load = _run(build, "Load the images for testing")
    assert '--override-arch "$arch"' in load, "without it both tags hold the image of the runner"
    assert jobs["publish-images"]["needs"] == "build-images"


def test_the_scanned_image_is_the_published_image():
    """A second build can install other packages, so publishing pushes the scanned file."""
    jobs = _jobs()
    build, publish = jobs["build-images"], jobs["publish-images"]

    assert _step(build, "docker/build-push-action")["outputs"].endswith("/image.tar")
    assert "oci-archive:$RUNNER_TEMP/image.tar" in _run(build, "Load the images for testing")
    assert _step(build, "actions/upload-artifact")["path"].endswith("/image.tar")
    assert build["outputs"]["artifact-id"] == "${{ steps.artifact.outputs.artifact-id }}"
    download = _step(publish, "actions/download-artifact")
    assert download["artifact-ids"] == "${{ needs.build-images.outputs.artifact-id }}"
    assert not any("build-push-action" in step.get("uses", "") for step in publish["steps"])
    assert "skopeo copy --all --preserve-digests" in _run(publish, "Push the scanned images")


def test_only_pull_request_runs_are_cancelled():
    """A newer run can fail its scan, so it must not cancel a run that is publishing."""
    concurrency = yaml.safe_load((_WORKFLOWS / "docker.yml").read_text(encoding="utf-8"))["concurrency"]

    assert concurrency["cancel-in-progress"] == "${{ github.event_name == 'pull_request' }}"


def test_weekly_rebuild_covers_main_and_the_latest_release():
    """Both sets of tags are rebuilt, and a release rebuild never takes over latest."""
    jobs = _jobs("docker-rebuild.yml")

    for name in ("main", "release"):
        assert jobs[name]["uses"] == "$/.github/workflows/docker.yml"
        assert jobs[name]["if"] == "github.ref == 'refs/heads/main'"
    assert "with" not in jobs["main"]
    assert jobs["release"]["with"] == {"tag": "${{ needs.find-release.outputs.tag }}"}

    meta = _step(_jobs()["build-images"], "docker/metadata-action")
    assert meta["flavor"] == "latest=false"
    assert "type=raw,value=latest,enable=${{ !inputs.tag && github.ref == 'refs/heads/main' }}" in meta["tags"]
