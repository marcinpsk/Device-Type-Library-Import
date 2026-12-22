import os
import re
from unittest.mock import MagicMock, call, mock_open, patch

import pytest
import yaml
from git import Actor
from git import Repo as GitRepo
from git import exc as git_exc

from core.errors import UnknownError
from core.log_handler import LogHandler
from core.repo import (
    DTLRepo,
    GitBranchNotFoundError,
    GitCommandError,
    GitInvalidRepositoryError,
    InvalidGitURLError,
    InvalidRepoPathError,
    _reached_through_link,
    _resolve_index_path,
    _safe_index_load,
    _safe_json_load,
    _safe_pickle_load,
    normalize_port_mappings,
    validate_git_url,
)


def _dtl_repo(config, repo_path, handle):
    """Construct DTLRepo with *repo_path* on the config, which is where it now lives."""
    config.repo_path = repo_path
    return DTLRepo(config, handle)


def _clone_present(present=True):
    """Steer only the .git probe in DTLRepo.__init__, leaving every other path check real."""
    real_exists = os.path.exists
    return patch(
        "os.path.exists",
        side_effect=lambda p: present if str(p).endswith(".git") else real_exists(p),
    )


class TestValidateGitUrl:
    """Tests for Git URL validation logic (HTTPS, SSH, file://, and invalid cases)."""

    def test_https_valid(self):
        ok, err = validate_git_url("https://github.com/org/repo.git")
        assert ok is True
        assert err is None

    def test_https_no_hostname_invalid(self):
        ok, _err = validate_git_url("https://")
        assert ok is False

    def test_git_at_scp_valid(self):
        ok, _err = validate_git_url("git@github.com:org/repo.git")
        assert ok is True

    def test_git_at_no_colon_invalid(self):
        ok, _err = validate_git_url("git@github.com/org/repo.git")
        assert ok is False

    def test_ssh_valid(self):
        ok, _err = validate_git_url("ssh://git@github.com/org/repo.git")
        assert ok is True

    def test_ssh_no_hostname_invalid(self):
        ok, _err = validate_git_url("ssh://")
        assert ok is False

    def test_file_valid(self):
        ok, _err = validate_git_url("file:///tmp/repo")
        assert ok is True

    def test_file_empty_path_invalid(self):
        ok, _err = validate_git_url("file://")
        assert ok is False

    def test_empty_url_invalid(self):
        ok, err = validate_git_url("")
        assert ok is False
        assert "Empty" in err

    def test_ftp_invalid(self):
        ok, _err = validate_git_url("ftp://example.com/repo.git")
        assert ok is False

    def test_none_invalid(self):
        ok, _err = validate_git_url(None)
        assert ok is False


class TestDTLRepoInit:
    """Tests for DTLRepo initialisation: path validation, clone vs pull branching."""

    def _make_repo(self, isdir=True, mock_repo=None):
        mock_args = MagicMock()
        mock_args.repo_url = "https://github.com/org/repo.git"
        mock_args.repo_branch = "master"
        mock_handle = MagicMock()
        with (
            _clone_present(isdir),
            patch("core.repo.Repo") as MockRepo,
        ):
            if mock_repo:
                MockRepo.return_value = mock_repo
                MockRepo.clone_from.return_value = mock_repo
            repo = _dtl_repo(mock_args, "/tmp/repo", mock_handle)
        return repo, mock_handle

    def test_pulls_when_dir_exists(self):
        mock_args = MagicMock()
        mock_args.repo_url = "https://github.com/org/repo.git"
        mock_args.repo_branch = "master"
        mock_handle = MagicMock()
        with (
            _clone_present(),
            patch("core.repo.Repo") as MockRepo,
        ):
            mock_git_repo = MagicMock()
            mock_git_repo.remotes.origin.url = "https://github.com/org/repo.git"
            ref = MagicMock()
            ref.name = "origin/master"
            mock_git_repo.remotes.origin.refs = [ref]
            MockRepo.return_value = mock_git_repo
            _dtl_repo(mock_args, "/tmp/repo", mock_handle)
        mock_git_repo.remotes.origin.fetch.assert_called_once_with(prune=True)
        mock_git_repo.git.checkout.assert_called_with("-B", "master", "origin/master")

    def test_clones_when_dir_missing(self):
        mock_args = MagicMock()
        mock_args.repo_url = "https://github.com/org/repo.git"
        mock_args.repo_branch = "master"
        mock_handle = MagicMock()
        with (
            _clone_present(False),
            patch("core.repo.Repo") as MockRepo,
        ):
            mock_cloned = MagicMock()
            MockRepo.clone_from.return_value = mock_cloned
            _dtl_repo(mock_args, "/tmp/repo", mock_handle)
        MockRepo.clone_from.assert_called_once()

    def test_invalid_url_raises_before_the_clone_path(self):
        mock_args = MagicMock()
        mock_args.repo_url = "ftp://bad.url"
        mock_args.repo_branch = "master"
        with _clone_present(False), patch("core.repo.Repo"):
            with pytest.raises(InvalidGitURLError, match=re.escape("Invalid Git URL: ftp://bad.url")):
                _dtl_repo(mock_args, "/tmp/repo", LogHandler(False))

    def test_invalid_path_raises_before_repository_access(self, tmp_path):
        invalid_path = tmp_path / "repo-file"
        invalid_path.write_text("not a directory")
        config = MagicMock(repo_url="https://github.com/org/repo.git", repo_branch="master")

        with pytest.raises(InvalidRepoPathError, match="exists but is not a directory"):
            _dtl_repo(config, str(invalid_path), LogHandler(False))


class TestDTLRepoLocalMode:
    """REPO_URL=local reads REPO_PATH as it stands: no clone, no fetch, no .git."""

    @staticmethod
    def _make_library(path, *dir_names):
        """Create a library checkout at *path* holding one YAML file under each named directory."""
        path.mkdir(parents=True, exist_ok=True)
        for name in dir_names:
            vendor = path / name / "TestVendor"
            vendor.mkdir(parents=True)
            (vendor / "device.yaml").write_text("manufacturer: TestVendor\nmodel: Test\n")
        return path

    def _init_local(self, repo_path, url="local", handle=None):
        config = MagicMock(repo_url=url, repo_branch="master")
        return _dtl_repo(config, str(repo_path), handle or LogHandler(False))

    def test_reads_the_checkout_without_running_git(self, tmp_path, mock_git_repo):
        """The whole point of the sentinel: the files are read and git is never reached."""
        library = self._make_library(tmp_path / "library", "device-types")

        repo = self._init_local(library)
        files, vendors = repo.get_devices(repo.get_devices_path())

        assert [os.path.basename(path) for path in files] == ["device.yaml"]
        assert vendors == [{"name": "TestVendor", "slug": "testvendor"}]
        assert [parsed["model"] for parsed in repo.parse_files(files)] == ["Test"]
        assert not (library / ".git").exists()
        mock_git_repo.assert_not_called()
        mock_git_repo.clone_from.assert_not_called()

    @pytest.mark.parametrize("value", ["local", "LOCAL", "Local", "  local  "])
    def test_the_sentinel_ignores_case_and_padding(self, value, tmp_path, mock_git_repo):
        library = self._make_library(tmp_path / "library", "device-types")

        self._init_local(library, url=value)

        mock_git_repo.assert_not_called()
        mock_git_repo.clone_from.assert_not_called()

    @pytest.mark.parametrize("present", ["device-types", "module-types", "rack-types"])
    def test_one_library_directory_is_enough(self, present, tmp_path, mock_git_repo):
        """Export mode accepts any one of the three, so local import mode must agree."""
        library = self._make_library(tmp_path / "library", present)

        self._init_local(library)

        mock_git_repo.assert_not_called()

    def test_a_missing_directory_is_reported_as_a_path_error(self, tmp_path):
        with pytest.raises(InvalidRepoPathError, match="existing directory"):
            self._init_local(tmp_path / "absent")

    def test_a_directory_without_library_directories_is_rejected(self, tmp_path):
        """An unrelated path would otherwise import nothing and still exit successfully."""
        empty = tmp_path / "library"
        empty.mkdir()

        with pytest.raises(InvalidRepoPathError, match="No device-type library found"):
            self._init_local(empty)

    def test_a_stray_file_named_like_a_library_directory_is_rejected(self, tmp_path):
        library = tmp_path / "library"
        library.mkdir()
        (library / "device-types").write_text("not a directory")

        with pytest.raises(InvalidRepoPathError, match="No device-type library found"):
            self._init_local(library)

    @pytest.mark.skipif(hasattr(os, "geteuid") and os.geteuid() == 0, reason="root ignores the write bit")
    def test_a_read_only_checkout_is_accepted(self, tmp_path):
        """The air-gapped case: nothing writes to REPO_PATH, so a read-only mount must work."""
        library = self._make_library(tmp_path / "library", "device-types")
        library.chmod(0o555)

        try:
            repo = self._init_local(library)
            assert repo.get_devices(repo.get_devices_path())[0]
        finally:
            library.chmod(0o755)

    def test_the_branch_is_left_unused(self, tmp_path, mock_git_repo):
        """No checkout happens, so REPO_BRANCH must not reach git (config warns about it instead)."""
        library = self._make_library(tmp_path / "library", "device-types")
        config = MagicMock(repo_url="local", repo_branch="a-branch-that-does-not-exist")

        _dtl_repo(config, str(library), LogHandler(False))

        mock_git_repo.assert_not_called()


@pytest.mark.real_git
class TestDTLRepoRealGit:
    """Clone/pull branching driven against a real local Git repository (no git mocks)."""

    # Pinned so the fixture never depends on ambient git config or on getpass.getuser().
    ACTOR = Actor("DTL test", "dtl-test@example.invalid")

    @classmethod
    def _commit(cls, repo, path, message):
        """Stage *path* in *repo* and commit it under the fixed test identity."""
        repo.index.add([path])
        repo.index.commit(message, author=cls.ACTOR, committer=cls.ACTOR)

    @classmethod
    def _make_source_repo(cls, path):
        """Create a real git repository at *path* holding one device-type file."""
        source = GitRepo.init(path, initial_branch="master")
        devices = path / "device-types" / "TestVendor"
        devices.mkdir(parents=True)
        (devices / "device.yaml").write_text("manufacturer: TestVendor\nmodel: Test\n")
        cls._commit(source, "device-types/TestVendor/device.yaml", "initial")
        return source

    def _init_dtl(self, source, target):
        """Run DTLRepo against *source* and *target*."""
        mock_args = MagicMock()
        mock_args.repo_url = f"file://{source}"
        mock_args.repo_branch = "master"
        _dtl_repo(mock_args, str(target), LogHandler(False))

    def test_clones_into_existing_empty_directory(self, tmp_path):
        """A mounted-but-empty target (Docker volume on first run) must be cloned into, not pulled."""
        source = tmp_path / "source"
        source.mkdir()
        self._make_source_repo(source)

        target = tmp_path / "repo"
        target.mkdir()

        self._init_dtl(source, target)

        assert (target / ".git").is_dir()
        assert (target / "device-types" / "TestVendor" / "device.yaml").is_file()

    def test_pulls_when_target_is_an_existing_clone(self, tmp_path):
        """A second run over an existing clone must fetch new upstream commits."""
        source = tmp_path / "source"
        source.mkdir()
        source_repo = self._make_source_repo(source)

        target = tmp_path / "repo"
        target.mkdir()
        self._init_dtl(source, target)

        new_file = source / "device-types" / "TestVendor" / "second.yaml"
        new_file.write_text("manufacturer: TestVendor\nmodel: Second\n")
        self._commit(source_repo, "device-types/TestVendor/second.yaml", "second device")

        self._init_dtl(source, target)

        assert (target / "device-types" / "TestVendor" / "second.yaml").is_file()

    def test_a_pull_ignores_an_inherited_git_work_tree(self, tmp_path, monkeypatch):
        """An exported GIT_DIR or GIT_WORK_TREE for another checkout must not receive the checkout."""
        source = tmp_path / "source"
        source.mkdir()
        source_repo = self._make_source_repo(source)
        target = tmp_path / "repo"
        target.mkdir()
        self._init_dtl(source, target)
        foreign = tmp_path / "foreign"
        foreign.mkdir()
        foreign_head = self._make_source_repo(foreign).head.commit.hexsha
        (source / "device-types" / "TestVendor" / "second.yaml").write_text("manufacturer: TestVendor\nmodel: Second\n")
        self._commit(source_repo, "device-types/TestVendor/second.yaml", "second device")
        foreign_index = (foreign / ".git" / "index").read_bytes()
        monkeypatch.setenv("GIT_DIR", str(foreign / ".git"))
        monkeypatch.setenv("GIT_WORK_TREE", str(foreign))
        monkeypatch.setenv("GIT_INDEX_FILE", str(foreign / ".git" / "index"))
        monkeypatch.setenv("GIT_COMMON_DIR", str(foreign / ".git"))
        monkeypatch.setenv("GIT_OBJECT_DIRECTORY", str(foreign / ".git" / "objects"))

        self._init_dtl(source, target)

        assert (target / "device-types" / "TestVendor" / "second.yaml").is_file()
        assert not (foreign / "device-types" / "TestVendor" / "second.yaml").exists()
        assert GitRepo(foreign).head.commit.hexsha == foreign_head
        assert (foreign / ".git" / "index").read_bytes() == foreign_index

    def test_pulls_when_target_is_a_git_worktree(self, tmp_path):
        """A worktree holds .git as a file, so testing for a .git directory would clone over it."""
        source = tmp_path / "source"
        source.mkdir()
        self._make_source_repo(source)

        clone = tmp_path / "clone"
        clone.mkdir()
        self._init_dtl(source, clone)
        # Park the clone on another branch so the worktree below can hold master.
        clone_repo = GitRepo(clone)
        clone_repo.git.checkout("-b", "parked")

        worktree = tmp_path / "worktree"
        clone_repo.git.worktree("add", str(worktree), "master")
        assert (worktree / ".git").is_file(), "a worktree must have .git as a file for this test to mean anything"

        self._init_dtl(source, worktree)

        assert (worktree / "device-types" / "TestVendor" / "device.yaml").is_file()


class TestDTLRepoPathMethods:
    """Tests for DTLRepo path helper methods (get_relative_path, get_absolute_path, etc.)."""

    def _make_repo(self):
        mock_args = MagicMock()
        mock_args.repo_url = "https://github.com/org/repo.git"
        mock_args.repo_branch = "master"
        mock_handle = MagicMock()
        with (
            _clone_present(),
            patch("core.repo.Repo") as MockRepo,
        ):
            mock_git_repo = MagicMock()
            mock_git_repo.remotes.origin.url = "https://github.com/org/repo.git"
            ref = MagicMock()
            ref.name = "origin/master"
            mock_git_repo.remotes.origin.refs = [ref]
            MockRepo.return_value = mock_git_repo
            return _dtl_repo(mock_args, "/tmp/repo", mock_handle)

    def test_get_relative_path(self):
        repo = self._make_repo()
        assert repo.get_relative_path() == "/tmp/repo"

    def test_get_devices_path(self):
        repo = self._make_repo()
        assert repo.get_devices_path().endswith("device-types")

    def test_get_modules_path(self):
        repo = self._make_repo()
        assert repo.get_modules_path().endswith("module-types")


class TestPullRepo:
    """Tests for DTLRepo.pull_repo(): origin URL validation, pull success, and error handling."""

    def test_pull_repo_invalid_origin_raises(self):
        """An invalid existing origin stops before fetch."""
        mock_args = MagicMock()
        mock_args.repo_url = "ftp://bad"
        mock_args.repo_branch = "master"
        with (
            _clone_present(),
            patch("core.repo.Repo") as MockRepo,
        ):
            mock_git_repo = MagicMock()
            # origin URL matches configured URL → validate origin path
            mock_git_repo.remotes.origin.url = "ftp://bad"
            MockRepo.return_value = mock_git_repo
            with pytest.raises(InvalidGitURLError):
                _dtl_repo(mock_args, "/tmp/repo", LogHandler(False))
        mock_git_repo.remotes.origin.fetch.assert_not_called()

    def test_pull_repo_invalid_configured_url_raises(self):
        """An invalid configured URL stops before the origin changes."""
        mock_args = MagicMock()
        mock_args.repo_url = "ftp://bad-config"
        mock_args.repo_branch = "master"
        with (
            _clone_present(),
            patch("core.repo.Repo") as MockRepo,
        ):
            mock_git_repo = MagicMock()
            mock_git_repo.remotes.origin.url = "https://github.com/org/repo.git"
            MockRepo.return_value = mock_git_repo
            with pytest.raises(InvalidGitURLError):
                _dtl_repo(mock_args, "/tmp/repo", LogHandler(False))
        mock_git_repo.remotes.origin.set_url.assert_not_called()

    def test_pull_repo_updates_remote_url_when_different(self):
        """When REPO_URL differs from origin URL, the remote is updated before fetching."""
        mock_args = MagicMock()
        mock_args.repo_url = "https://github.com/new-org/repo.git"
        mock_args.repo_branch = "main"
        mock_handle = MagicMock()
        with (
            _clone_present(),
            patch("core.repo.Repo") as MockRepo,
        ):
            mock_git_repo = MagicMock()
            mock_git_repo.remotes.origin.url = "https://github.com/old-org/repo.git"
            ref = MagicMock()
            ref.name = "origin/main"
            mock_git_repo.remotes.origin.refs = [ref]
            MockRepo.return_value = mock_git_repo
            _dtl_repo(mock_args, "/tmp/repo", mock_handle)
        assert mock_git_repo.remotes.origin.method_calls[:2] == [
            call.set_url("https://github.com/new-org/repo.git"),
            call.fetch(prune=True),
        ]

    def test_pull_repo_branch_not_found_raises(self):
        """A missing configured branch stops before checkout."""
        mock_args = MagicMock()
        mock_args.repo_url = "https://github.com/org/repo.git"
        mock_args.repo_branch = "missing-branch"
        with (
            _clone_present(),
            patch("core.repo.Repo") as MockRepo,
        ):
            mock_git_repo = MagicMock()
            mock_git_repo.remotes.origin.url = "https://github.com/org/repo.git"
            ref = MagicMock()
            ref.name = "origin/master"
            mock_git_repo.remotes.origin.refs = [ref]
            MockRepo.return_value = mock_git_repo
            with pytest.raises(GitBranchNotFoundError):
                _dtl_repo(mock_args, "/tmp/repo", LogHandler(False))
        mock_git_repo.git.checkout.assert_not_called()

    def test_pull_repo_git_command_error_raises(self):
        mock_args = MagicMock()
        mock_args.repo_url = "https://github.com/org/repo.git"
        mock_args.repo_branch = "master"
        with (
            _clone_present(),
            patch("core.repo.Repo") as MockRepo,
        ):
            mock_git_repo = MagicMock()
            mock_git_repo.remotes.origin.url = "https://github.com/org/repo.git"
            mock_git_repo.remotes.origin.fetch.side_effect = git_exc.GitCommandError("fetch", 1)
            MockRepo.return_value = mock_git_repo
            with pytest.raises(GitCommandError) as exc_info:
                _dtl_repo(mock_args, "/tmp/repo", LogHandler(False))
        assert "cmdline: fetch" in exc_info.value.formatted_traceback

    def test_repo_open_git_error_uses_the_configured_url_without_reading_self_repo(self):
        """Repo construction can fail before self.repo or its origin exists."""
        mock_args = MagicMock(repo_url="https://example.invalid/repo.git", repo_branch="master")
        failure = git_exc.GitCommandError("status", 1)

        with _clone_present(), patch("core.repo.Repo", side_effect=failure):
            with pytest.raises(GitCommandError, match=re.escape("https://example.invalid/repo.git")) as exc_info:
                _dtl_repo(mock_args, "/tmp/repo", LogHandler(False))

        assert "cmdline: status" in exc_info.value.formatted_traceback

    def test_pull_repo_generic_error_raises(self):
        mock_args = MagicMock()
        mock_args.repo_url = "https://github.com/org/repo.git"
        mock_args.repo_branch = "master"
        with (
            _clone_present(),
            patch("core.repo.Repo") as MockRepo,
        ):
            mock_git_repo = MagicMock()
            mock_git_repo.remotes.origin.url = "https://github.com/org/repo.git"
            mock_git_repo.remotes.origin.fetch.side_effect = RuntimeError("network error")
            MockRepo.return_value = mock_git_repo
            with pytest.raises(UnknownError) as exc_info:
                _dtl_repo(mock_args, "/tmp/repo", LogHandler(False))
        assert "RuntimeError: network error" in exc_info.value.formatted_traceback

    def test_invalid_git_repository_raises_its_catalogue_error(self):
        mock_args = MagicMock(repo_url="https://github.com/org/repo.git", repo_branch="master")
        invalid = git_exc.InvalidGitRepositoryError("/tmp/repo")

        with _clone_present(), patch("core.repo.Repo", side_effect=invalid):
            with pytest.raises(
                GitInvalidRepositoryError, match=re.escape('The repo "/tmp/repo" is not a valid git repo.')
            ):
                _dtl_repo(mock_args, "/tmp/repo", LogHandler(False))


class TestCloneRepo:
    """Tests for DTLRepo.clone_repo(): successful clone and git error handling."""

    def test_clone_repo_git_error_raises(self):
        mock_args = MagicMock()
        mock_args.repo_url = "https://github.com/org/repo.git"
        mock_args.repo_branch = "master"
        with (
            _clone_present(False),
            patch("core.repo.Repo") as MockRepo,
        ):
            MockRepo.clone_from.side_effect = git_exc.GitCommandError("clone", 128)
            with pytest.raises(GitCommandError):
                _dtl_repo(mock_args, "/tmp/repo", LogHandler(False))

    def test_clone_repo_generic_error_raises(self):
        mock_args = MagicMock()
        mock_args.repo_url = "https://github.com/org/repo.git"
        mock_args.repo_branch = "master"
        with (
            _clone_present(False),
            patch("core.repo.Repo") as MockRepo,
        ):
            MockRepo.clone_from.side_effect = RuntimeError("failed")
            with pytest.raises(UnknownError):
                _dtl_repo(mock_args, "/tmp/repo", LogHandler(False))


class TestGetDevices:
    """Tests for DTLRepo.get_devices(): vendor filtering, YAML file discovery, and testing folder exclusion."""

    def _make_repo(self, tmp_path):
        (tmp_path / "repo").mkdir()
        mock_args = MagicMock()
        mock_args.repo_url = "https://github.com/org/repo.git"
        mock_args.repo_branch = "master"
        mock_handle = MagicMock()
        with patch("core.repo.Repo") as MockRepo:
            mock_git_repo = MagicMock()
            mock_git_repo.remotes.origin.url = "https://github.com/org/repo.git"
            ref = MagicMock()
            ref.name = "origin/master"
            mock_git_repo.remotes.origin.refs = [ref]
            MockRepo.return_value = mock_git_repo
            return _dtl_repo(mock_args, str(tmp_path / "repo"), mock_handle)

    def test_get_devices_all_vendors(self, tmp_path):
        repo = self._make_repo(tmp_path)
        devices = tmp_path / "devices"
        devices.mkdir()
        (devices / "Cisco").mkdir()
        (devices / "Juniper").mkdir()
        _files, vendors = repo.get_devices(str(devices))
        assert len(vendors) == 2
        assert any(v["name"] == "Cisco" for v in vendors)

    def test_get_devices_filters_vendors(self, tmp_path):
        repo = self._make_repo(tmp_path)
        devices = tmp_path / "devices"
        devices.mkdir()
        (devices / "Cisco").mkdir()
        (devices / "Juniper").mkdir()
        _files, vendors = repo.get_devices(str(devices), vendors=["cisco"])
        assert len(vendors) == 1
        assert vendors[0]["name"] == "Cisco"

    def test_get_devices_skips_testing_folder(self, tmp_path):
        repo = self._make_repo(tmp_path)
        devices = tmp_path / "devices"
        devices.mkdir()
        (devices / "Cisco").mkdir()
        (devices / "testing").mkdir()
        _files, vendors = repo.get_devices(str(devices))
        assert not any(v["name"] == "testing" for v in vendors)

    def test_get_devices_selects_folders_by_slug(self, tmp_path):
        """Discovery names a vendor by slug, so file selection must match folders the same way."""
        repo = self._make_repo(tmp_path)
        devices = tmp_path / "devices"
        devices.mkdir()
        for folder in ("Straße", "Strasse", "Amcrest", "amcrest"):
            (devices / folder).mkdir()
        _files, vendors = repo.get_devices(str(devices), vendors=["straße"])
        assert [v["name"] for v in vendors] == ["Straße"]
        _files, vendors = repo.get_devices(str(devices), vendors=["amcrest"])
        assert sorted(v["name"] for v in vendors) == ["Amcrest", "amcrest"]


class TestDiscoverVendors:
    """Tests for DTLRepo.discover_vendors(): vendor discovery across multiple paths with deduplication."""

    def _make_repo(self, tmp_path):
        (tmp_path / "repo").mkdir()
        mock_args = MagicMock()
        mock_args.repo_url = "https://github.com/org/repo.git"
        mock_args.repo_branch = "master"
        mock_handle = MagicMock()
        with patch("core.repo.Repo") as MockRepo:
            mock_git_repo = MagicMock()
            mock_git_repo.remotes.origin.url = "https://github.com/org/repo.git"
            ref = MagicMock()
            ref.name = "origin/master"
            mock_git_repo.remotes.origin.refs = [ref]
            MockRepo.return_value = mock_git_repo
            return _dtl_repo(mock_args, str(tmp_path / "repo"), mock_handle)

    def test_discovers_vendors_from_single_path(self, tmp_path):
        """Test discovery from a single existing path."""
        repo = self._make_repo(tmp_path)
        devices = tmp_path / "devices"
        (devices / "Cisco").mkdir(parents=True)
        (devices / "Juniper").mkdir()
        vendors = repo.discover_vendors(str(devices), str(tmp_path / "modules"), str(tmp_path / "racks"))
        assert len(vendors) == 2
        assert vendors[0]["name"] == "Cisco"
        assert vendors[0]["slug"] == "cisco"
        assert vendors[1]["name"] == "Juniper"
        assert vendors[1]["slug"] == "juniper"

    def test_discovers_vendors_from_multiple_paths(self, tmp_path):
        """Test discovery and merging from multiple paths."""
        repo = self._make_repo(tmp_path)
        (tmp_path / "devices" / "Cisco").mkdir(parents=True)
        (tmp_path / "devices" / "Juniper").mkdir()
        (tmp_path / "modules" / "Arista").mkdir(parents=True)
        (tmp_path / "modules" / "Cisco").mkdir()
        (tmp_path / "racks" / "Dell").mkdir(parents=True)
        vendors = repo.discover_vendors(str(tmp_path / "devices"), str(tmp_path / "modules"), str(tmp_path / "racks"))
        assert len(vendors) == 4
        vendor_names = [v["name"] for v in vendors]
        assert "Cisco" in vendor_names
        assert "Juniper" in vendor_names
        assert "Arista" in vendor_names
        assert "Dell" in vendor_names

    def test_deduplicates_vendors_across_paths(self, tmp_path):
        """Test that vendors appearing in multiple paths are deduplicated."""
        repo = self._make_repo(tmp_path)
        (tmp_path / "devices" / "Cisco").mkdir(parents=True)
        (tmp_path / "devices" / "Juniper").mkdir()
        (tmp_path / "modules" / "Cisco").mkdir(parents=True)
        (tmp_path / "modules" / "Arista").mkdir()
        (tmp_path / "racks" / "Cisco").mkdir(parents=True)
        vendors = repo.discover_vendors(str(tmp_path / "devices"), str(tmp_path / "modules"), str(tmp_path / "racks"))
        cisco_vendors = [v for v in vendors if v["slug"] == "cisco"]
        assert len(cisco_vendors) == 1
        assert len(vendors) == 3  # Cisco, Juniper, Arista

    def test_skips_testing_folder(self, tmp_path):
        """Test that 'testing' folder (case-insensitive) is excluded."""
        repo = self._make_repo(tmp_path)
        devices = tmp_path / "devices"
        (devices / "Cisco").mkdir(parents=True)
        (devices / "testing").mkdir()
        (devices / "Testing").mkdir()
        (devices / "TESTING").mkdir()
        vendors = repo.discover_vendors(str(devices), str(tmp_path / "modules"), str(tmp_path / "racks"))
        assert len(vendors) == 1
        assert vendors[0]["name"] == "Cisco"
        assert not any(v["name"].lower() == "testing" for v in vendors)

    def test_handles_nonexistent_paths(self, tmp_path):
        """Test graceful handling of non-existent paths."""
        repo = self._make_repo(tmp_path)
        devices = tmp_path / "devices"
        (devices / "Cisco").mkdir(parents=True)
        # modules and racks paths are never created → os.path.exists returns False
        vendors = repo.discover_vendors(str(devices), str(tmp_path / "modules"), str(tmp_path / "racks"))
        assert len(vendors) == 1
        assert vendors[0]["name"] == "Cisco"

    def test_handles_all_nonexistent_paths(self, tmp_path):
        """Test that all non-existent paths returns empty list."""
        repo = self._make_repo(tmp_path)
        vendors = repo.discover_vendors(str(tmp_path / "devices"), str(tmp_path / "modules"), str(tmp_path / "racks"))
        assert vendors == []

    def test_handles_os_errors_gracefully(self, tmp_path):
        """Test graceful handling of OS errors when listing directories."""
        repo = self._make_repo(tmp_path)

        def mock_listdir(path):
            if "devices" in path:
                raise OSError("Permission denied")
            if "modules" in path:
                return ["Cisco"]
            return []

        with (
            patch("os.path.exists", return_value=True),
            patch("os.listdir", side_effect=mock_listdir),
            patch("os.path.isdir", return_value=True),
        ):
            vendors = repo.discover_vendors(
                str(tmp_path / "devices"), str(tmp_path / "modules"), str(tmp_path / "racks")
            )

        assert len(vendors) == 1
        assert vendors[0]["name"] == "Cisco"

    def test_skips_non_directory_entries(self, tmp_path):
        """Test that files (non-directories) are skipped."""
        repo = self._make_repo(tmp_path)
        devices = tmp_path / "devices"
        (devices / "Cisco").mkdir(parents=True)
        (devices / "README.md").write_text("readme")  # file, not directory
        vendors = repo.discover_vendors(str(devices), str(tmp_path / "modules"), str(tmp_path / "racks"))
        assert len(vendors) == 1
        assert vendors[0]["name"] == "Cisco"

    def test_returns_sorted_by_slug(self, tmp_path):
        """Test that vendors are returned sorted by slug."""
        repo = self._make_repo(tmp_path)
        devices = tmp_path / "devices"
        for name in ["Zebra", "Arista", "Cisco", "Dell"]:
            (devices / name).mkdir(parents=True)
        vendors = repo.discover_vendors(str(devices), str(tmp_path / "modules"), str(tmp_path / "racks"))
        slugs = [v["slug"] for v in vendors]
        assert slugs == sorted(slugs)
        assert slugs == ["arista", "cisco", "dell", "zebra"]

    def test_uses_slug_format_correctly(self, tmp_path):
        """Test that slug_format is applied correctly to vendor names."""
        repo = self._make_repo(tmp_path)
        devices = tmp_path / "devices"
        (devices / "Extreme Networks").mkdir(parents=True)
        (devices / "HPE-Aruba").mkdir()
        vendors = repo.discover_vendors(str(devices), str(tmp_path / "modules"), str(tmp_path / "racks"))
        assert len(vendors) == 2
        assert any(v["slug"] == "extreme-networks" for v in vendors)
        assert any(v["slug"] == "hpe-aruba" for v in vendors)

    def test_vendor_name_selection_is_deterministic_for_same_slug(self, tmp_path):
        """Vendor name must be deterministic when multiple folders map to same slug.

        When two folder names produce the same slug, the alphabetically first
        folder name must always win regardless of os.listdir() iteration order.

        Before the fix, os.listdir() was non-deterministic, so "Nokia" vs "nokia"
        folders could produce different vendor names across runs.
        """
        repo = self._make_repo(tmp_path)
        devices = tmp_path / "devices"
        (devices / "Nokia").mkdir(parents=True)
        (devices / "nokia").mkdir()
        vendors = repo.discover_vendors(str(devices), str(tmp_path / "modules"), str(tmp_path / "racks"))
        # sorted("Nokia", "nokia") → "Nokia" < "nokia" (uppercase sorts first in ASCII)
        assert len(vendors) == 1
        assert vendors[0]["name"] == "Nokia"  # alphabetically first


class TestParseFilesExtended:
    """Tests for DTLRepo.parse_files(): parallel parsing, slug filtering, error handling, and progress iteration."""

    def _make_repo(self):
        mock_args = MagicMock()
        mock_args.repo_url = "https://github.com/org/repo.git"
        mock_args.repo_branch = "master"
        mock_handle = MagicMock()
        with (
            patch("os.path.isdir", return_value=True),
            patch("core.repo.Repo") as MockRepo,
        ):
            mock_git_repo = MagicMock()
            mock_git_repo.remotes.origin.url = "https://github.com/org/repo.git"
            ref = MagicMock()
            ref.name = "origin/master"
            mock_git_repo.remotes.origin.refs = [ref]
            MockRepo.return_value = mock_git_repo
            repo = _dtl_repo(mock_args, "/tmp/repo", mock_handle)
        return repo, mock_handle

    def test_a_file_that_will_not_parse_is_reported_by_name(self, tmp_path):
        """A skipped file is a device type the run did not import, so it is not verbose-only."""
        repo, mock_handle = self._make_repo()
        bad = tmp_path / "bad.yaml"
        bad.write_text("---\n: invalid: [yaml: !!!", encoding="utf-8")

        results = repo.parse_files([str(bad)])

        assert results == []
        logged = " ".join(str(call) for call in mock_handle.log.call_args_list)
        assert str(bad) in logged
        mock_handle.verbose_log.assert_not_called()

    def test_progress_iterable_consumed(self):
        repo, _ = self._make_repo()
        yaml_content = "manufacturer: Cisco\nmodel: Switch\nslug: switch\n"
        it = iter([None])
        with patch("builtins.open", mock_open(read_data=yaml_content)):
            repo.parse_files(["/tmp/repo/cisco/switch.yaml"], progress=it)
        with pytest.raises(StopIteration):
            next(it)


def test_slug_format():
    # We need to mock settings because DTLRepo might use it or be used by it,
    # but here we are just testing a method.
    # However, creating DTLRepo instance requires args, repo_path, handler.

    mock_args = MagicMock()
    mock_args.repo_url = "https://example.invalid/repo.git"
    mock_args.repo_branch = "master"

    mock_handle = MagicMock()

    # We mock 'os.path.isdir' to avoid git operations in __init__
    with patch("os.path.isdir", return_value=True), patch("core.repo.Repo"):
        repo = _dtl_repo(mock_args, "/tmp/repo", mock_handle)

        assert repo.slug_format("Cisco Systems") == "cisco-systems"
        assert repo.slug_format("HP Enterprise") == "hp-enterprise"
        assert repo.slug_format("Juniper") == "juniper"


def test_parse_files():
    mock_args = MagicMock()
    mock_args.repo_url = "https://example.invalid/repo.git"
    mock_args.repo_branch = "master"
    mock_handle = MagicMock()

    with patch("os.path.isdir", return_value=True), patch("core.repo.Repo"):
        repo = _dtl_repo(mock_args, "/tmp/repo", mock_handle)

        # Mock file content
        yaml_content = """
manufacturer: Cisco
model: C9300-24T
slug: c9300-24t
part_number: C9300-24T-A
"""
        with patch("builtins.open", mock_open(read_data=yaml_content)):
            # We pass a dummy file path
            files = ["/tmp/repo/cisco/c9300.yaml"]

            # Test without slug filtering
            results = repo.parse_files(files)
            assert len(results) == 1
            assert results[0]["manufacturer"]["slug"] == "cisco"
            assert results[0]["model"] == "C9300-24T"

            # Test with matching slug filtering
            results_filtered = repo.parse_files(files, slugs=["c9300"])
            assert len(results_filtered) == 1

            # Test with non-matching slug filtering
            results_filtered_out = repo.parse_files(files, slugs=["juniper"])
            assert len(results_filtered_out) == 0


def test_parse_files_missing_slug_does_not_crash():
    mock_args = MagicMock()
    mock_args.repo_url = "https://example.invalid/repo.git"
    mock_args.repo_branch = "master"
    mock_handle = MagicMock()

    with patch("os.path.isdir", return_value=True), patch("core.repo.Repo"):
        repo = _dtl_repo(mock_args, "/tmp/repo", mock_handle)

        yaml_content = """
manufacturer: Cisco
model: AP4431-Module
"""
        with patch("builtins.open", mock_open(read_data=yaml_content)):
            files = ["/tmp/repo/cisco/module.yaml"]

            # Missing slug should still allow matching by model text
            results_filtered = repo.parse_files(files, slugs=["ap4431"])
            assert len(results_filtered) == 1

            # Non-matching filter should skip without raising KeyError
            results_filtered_out = repo.parse_files(files, slugs=["juniper"])
            assert len(results_filtered_out) == 0


# ---------------------------------------------------------------------------
# normalize_port_mappings tests
# ---------------------------------------------------------------------------


class TestNormalizePortMappings:
    """Tests for normalize_port_mappings."""

    # ── Old inline format ────────────────────────────────────────────────

    def test_inline_single_mapping(self):
        """Old inline rear_port/rear_port_position is converted to _mappings."""
        data = {
            "front-ports": [
                {
                    "name": "FP1",
                    "type": "8p8c",
                    "rear_port": "RP1",
                    "rear_port_position": 2,
                }
            ],
            "rear-ports": [{"name": "RP1"}],
        }
        err = normalize_port_mappings(data)
        assert err is None
        fp = data["front-ports"][0]
        assert "rear_port" not in fp
        assert "rear_port_position" not in fp
        assert fp["_mappings"] == [{"rear_port": "RP1", "front_port_position": 1, "rear_port_position": 2}]

    def test_inline_default_rear_port_position(self):
        """rear_port_position defaults to 1 when omitted."""
        data = {
            "front-ports": [{"name": "FP1", "type": "8p8c", "rear_port": "RP1"}],
            "rear-ports": [{"name": "RP1"}],
        }
        err = normalize_port_mappings(data)
        assert err is None
        assert data["front-ports"][0]["_mappings"] == [
            {"rear_port": "RP1", "front_port_position": 1, "rear_port_position": 1}
        ]

    def test_inline_multiple_front_ports(self):
        """Each inline front port gets its own _mappings list."""
        data = {
            "front-ports": [
                {"name": "FP1", "type": "8p8c", "rear_port": "RP1"},
                {"name": "FP2", "type": "8p8c", "rear_port": "RP2"},
            ],
            "rear-ports": [{"name": "RP1"}, {"name": "RP2"}],
        }
        err = normalize_port_mappings(data)
        assert err is None
        assert data["front-ports"][0]["_mappings"][0]["rear_port"] == "RP1"
        assert data["front-ports"][1]["_mappings"][0]["rear_port"] == "RP2"

    def test_no_front_ports_noop(self):
        """No front-ports and no port-mappings stanza returns None and doesn't modify data."""
        data = {"interfaces": [{"name": "eth0"}]}
        err = normalize_port_mappings(data)
        assert err is None
        assert "interfaces" in data

    def test_front_ports_without_rear_port_key_noop(self):
        """Front ports without rear_port inline key are left unchanged."""
        data = {
            "front-ports": [{"name": "FP1", "type": "8p8c"}],
        }
        err = normalize_port_mappings(data)
        assert err is None
        assert "_mappings" not in data["front-ports"][0]

    # ── New port-mappings stanza ─────────────────────────────────────────

    def test_stanza_single_mapping(self):
        """New port-mappings stanza is converted to _mappings on front port."""
        data = {
            "front-ports": [{"name": "FP1", "type": "8p8c"}],
            "rear-ports": [{"name": "RP1"}],
            "port-mappings": [{"front_port": "FP1", "rear_port": "RP1"}],
        }
        err = normalize_port_mappings(data)
        assert err is None
        assert "port-mappings" not in data
        assert data["front-ports"][0]["_mappings"] == [
            {"rear_port": "RP1", "front_port_position": 1, "rear_port_position": 1}
        ]

    def test_stanza_explicit_positions(self):
        """Explicit front_port_position and rear_port_position are preserved."""
        data = {
            "front-ports": [{"name": "FP1", "type": "8p8c"}],
            "rear-ports": [{"name": "RP1", "positions": 4}],
            "port-mappings": [
                {
                    "front_port": "FP1",
                    "rear_port": "RP1",
                    "front_port_position": 2,
                    "rear_port_position": 3,
                }
            ],
        }
        err = normalize_port_mappings(data)
        assert err is None
        assert data["front-ports"][0]["_mappings"] == [
            {"rear_port": "RP1", "front_port_position": 2, "rear_port_position": 3}
        ]

    def test_stanza_multi_mapping_one_front_port(self):
        """Multiple port-mappings for the same front port produce a list."""
        data = {
            "front-ports": [{"name": "FP1", "type": "8p8c"}],
            "rear-ports": [{"name": "RP1", "positions": 2}],
            "port-mappings": [
                {
                    "front_port": "FP1",
                    "rear_port": "RP1",
                    "front_port_position": 1,
                    "rear_port_position": 1,
                },
                {
                    "front_port": "FP1",
                    "rear_port": "RP1",
                    "front_port_position": 2,
                    "rear_port_position": 2,
                },
            ],
        }
        err = normalize_port_mappings(data)
        assert err is None
        assert sorted(
            data["front-ports"][0]["_mappings"],
            key=lambda m: (m["front_port_position"], m["rear_port_position"]),
        ) == [
            {"rear_port": "RP1", "front_port_position": 1, "rear_port_position": 1},
            {"rear_port": "RP1", "front_port_position": 2, "rear_port_position": 2},
        ]

    def test_stanza_missing_front_port_key_returns_error(self):
        """Missing front_port in a stanza entry returns an error string."""
        data = {
            "front-ports": [{"name": "FP1"}],
            "rear-ports": [{"name": "RP1"}],
            "port-mappings": [{"rear_port": "RP1"}],  # no front_port
        }
        err = normalize_port_mappings(data)
        assert err is not None
        assert err.startswith("Error:")

    def test_stanza_unknown_front_port_returns_error(self):
        """Stanza referencing a front port not in front-ports list returns error."""
        data = {
            "front-ports": [{"name": "FP1"}],
            "rear-ports": [{"name": "RP1"}],
            "port-mappings": [{"front_port": "UNKNOWN", "rear_port": "RP1"}],
        }
        err = normalize_port_mappings(data)
        assert err is not None
        assert "UNKNOWN" in err

    def test_stanza_unknown_rear_port_returns_error(self):
        """Stanza referencing a rear port not in rear-ports list returns error."""
        data = {
            "front-ports": [{"name": "FP1"}],
            "rear-ports": [{"name": "RP1"}],
            "port-mappings": [{"front_port": "FP1", "rear_port": "MISSING"}],
        }
        err = normalize_port_mappings(data)
        assert err is not None
        assert "MISSING" in err

    # ── Conflict detection ───────────────────────────────────────────────

    def test_both_formats_identical_is_accepted(self):
        """Both inline and stanza present with identical content is accepted."""
        data = {
            "front-ports": [
                {
                    "name": "FP1",
                    "type": "8p8c",
                    "rear_port": "RP1",
                    "rear_port_position": 1,
                }
            ],
            "rear-ports": [{"name": "RP1"}],
            "port-mappings": [
                {
                    "front_port": "FP1",
                    "rear_port": "RP1",
                    "front_port_position": 1,
                    "rear_port_position": 1,
                }
            ],
        }
        err = normalize_port_mappings(data)
        assert err is None

    def test_both_formats_conflicting_returns_error(self):
        """Both inline and stanza present with different mappings returns error."""
        data = {
            "front-ports": [
                {
                    "name": "FP1",
                    "type": "8p8c",
                    "rear_port": "RP1",
                    "rear_port_position": 1,
                }
            ],
            "rear-ports": [{"name": "RP1"}, {"name": "RP2"}],
            "port-mappings": [{"front_port": "FP1", "rear_port": "RP2"}],  # different rear port
        }
        err = normalize_port_mappings(data)
        assert err is not None
        assert "conflict" in err.lower() or "Error" in err

    def test_empty_stanza_is_deleted(self):
        """An explicit empty port-mappings list is removed and produces no error."""
        data = {
            "front-ports": [{"name": "FP1", "type": "8p8c"}],
            "rear-ports": [{"name": "RP1"}],
            "port-mappings": [],
        }
        err = normalize_port_mappings(data)
        assert err is None
        assert "port-mappings" not in data

    def test_null_stanza_is_deleted(self):
        """An explicit null port-mappings value is removed and produces no error."""
        data = {
            "front-ports": [{"name": "FP1", "type": "8p8c"}],
            "rear-ports": [{"name": "RP1"}],
            "port-mappings": None,
        }
        err = normalize_port_mappings(data)
        assert err is None
        assert "port-mappings" not in data

    @pytest.mark.parametrize("stanza", ["", "port-mappings:", "port-mappings: []"])
    def test_only_an_explicit_list_manages_front_port_mappings(self, stanza):
        data = yaml.safe_load(f"""
front-ports:
  - name: FP1
    type: 8p8c
  - name: FP2
    type: 8p8c
{stanza}
""")

        assert normalize_port_mappings(data) is None
        assert "port-mappings" not in data
        for port in data["front-ports"]:
            if stanza == "port-mappings: []":
                assert port["_mappings"] == []
            else:
                assert "_mappings" not in port

    @pytest.mark.parametrize(
        ("stanza", "expected"),
        [
            ("RP1", "Error: port-mappings must be a list: 'RP1'"),
            ("{FP1: RP1}", "Error: port-mappings must be a list: {'FP1': 'RP1'}"),
            ("[RP1]", "Error: port-mappings entry must be a mapping: 'RP1'"),
        ],
    )
    def test_malformed_stanza_returns_an_error(self, stanza, expected):
        data = yaml.safe_load(f"""
front-ports:
  - {{name: FP1, type: 8p8c}}
rear-ports:
  - {{name: RP1, type: 8p8c}}
port-mappings: {stanza}
""")

        assert normalize_port_mappings(data) == expected

    def test_empty_stanza_no_front_ports_still_deleted(self):
        """Empty port-mappings stanza with no front-ports is cleaned up (not silently skipped)."""
        data = {
            "port-mappings": [],
        }
        err = normalize_port_mappings(data)
        assert err is None
        assert "port-mappings" not in data

    def test_inline_unknown_rear_port_returns_error(self):
        """Inline rear_port reference to unknown rear port returns an error."""
        data = {
            "front-ports": [{"name": "FP1", "type": "8p8c", "rear_port": "MISSING"}],
            "rear-ports": [{"name": "RP1"}],
        }
        err = normalize_port_mappings(data)
        assert err is not None
        assert "MISSING" in err

    def test_inline_no_rear_ports_list_skips_validation(self):
        """Inline rear_port reference is accepted when rear-ports list is absent."""
        data = {
            "front-ports": [{"name": "FP1", "type": "8p8c", "rear_port": "ANY_NAME"}],
        }
        err = normalize_port_mappings(data)
        assert err is None
        assert data["front-ports"][0]["_mappings"][0]["rear_port"] == "ANY_NAME"

    def test_inline_empty_rear_ports_list_validates(self):
        """Inline rear_port reference fails when rear-ports: [] is declared (empty but present)."""
        data = {
            "front-ports": [{"name": "FP1", "type": "8p8c", "rear_port": "MISSING"}],
            "rear-ports": [],
        }
        err = normalize_port_mappings(data)
        assert err is not None
        assert "MISSING" in err

    def test_stanza_empty_rear_ports_list_validates(self):
        """Stanza rear_port reference fails when rear-ports: [] is declared (empty but present)."""
        data = {
            "front-ports": [{"name": "FP1"}],
            "rear-ports": [],
            "port-mappings": [{"front_port": "FP1", "rear_port": "MISSING"}],
        }
        err = normalize_port_mappings(data)
        assert err is not None
        assert "MISSING" in err


# ============================================================
# validate_repo_path tests
# ============================================================


class TestValidateRepoPath:
    """Tests for the validate_repo_path() helper."""

    def test_path_exists_is_file_returns_false(self, tmp_path):
        """Existing path that is a file (not directory) returns False."""
        from core.repo import validate_repo_path

        f = tmp_path / "not_a_dir.txt"
        f.write_text("x")
        ok, msg = validate_repo_path(str(f))
        assert ok is False
        assert "not a directory" in msg

    def test_path_exists_not_writable_returns_false(self, tmp_path):
        """Existing directory without write permission returns False."""
        from core.repo import validate_repo_path

        d = tmp_path / "readonly"
        d.mkdir()
        d.chmod(0o555)
        try:
            ok, msg = validate_repo_path(str(d))
            assert ok is False
            assert "not writable" in msg
        finally:
            d.chmod(0o755)

    def test_parent_not_writable_returns_false(self, tmp_path):
        """Non-existent path whose parent is not writable returns False."""
        from core.repo import validate_repo_path

        parent = tmp_path / "readonly_parent"
        parent.mkdir()
        parent.chmod(0o555)
        target = str(parent / "new_repo")
        try:
            ok, msg = validate_repo_path(target)
            assert ok is False
            assert "not writable" in msg
        finally:
            parent.chmod(0o755)

    def test_valid_new_path_returns_true(self, tmp_path):
        """Non-existent path with writable parent returns True."""
        from core.repo import validate_repo_path

        target = str(tmp_path / "new_repo")
        ok, msg = validate_repo_path(target)
        assert ok is True
        assert msg == ""

    def test_valid_existing_dir_returns_true(self, tmp_path):
        """Existing writable directory returns True."""
        from core.repo import validate_repo_path

        ok, _msg = validate_repo_path(str(tmp_path))
        assert ok is True


# ============================================================
# parse_single_file error path tests
# ============================================================


def test_parse_device_type_returns_error_when_normalize_fails(tmp_path):
    """normalize_port_mappings returning an error propagates as return value.

    Covers repo.py lines 225-226: 'if err: return err'.
    """
    from unittest.mock import patch

    from core.repo import parse_single_file

    yaml_file = tmp_path / "test.yaml"
    yaml_file.write_text("manufacturer: Test\nmodel: M1\nslug: m1\n")

    with patch("core.repo.normalize_port_mappings", return_value="Error: invalid mapping"):
        result = parse_single_file(str(yaml_file))
    assert result == "Error: invalid mapping"


@pytest.mark.parametrize(
    ("extra", "field"),
    [
        ("comments: 2026-12-22\n", "comments"),
        ("weight: .nan\n", "weight"),
        ("interfaces:\n  - name: eth0\n    label: 2026-12-22\n", "interfaces"),
        ("2026-12-22: text\n", "2026-12-22"),
    ],
    ids=["date", "nan", "component", "key"],
)
def test_parse_single_file_refuses_a_value_json_cannot_hold(tmp_path, extra, field):
    """NetBox receives the definition as JSON, so such a value used to end the run with a TypeError."""
    from core.repo import parse_single_file

    yaml_file = tmp_path / "test.yaml"
    yaml_file.write_text("manufacturer: Test\nmodel: M1\n" + extra)

    result = parse_single_file(str(yaml_file))
    assert isinstance(result, str)
    assert result.startswith(f"Error: {field} must hold JSON values only")


def test_parse_single_file_converts_profile_to_dict(tmp_path):
    """Profile string should be converted to a name-based dict for pynetbox."""
    from core.repo import parse_single_file

    yaml_file = tmp_path / "test.yaml"
    yaml_file.write_text("manufacturer: Test\nmodel: M1\nprofile: Power supply\n")

    result = parse_single_file(str(yaml_file))
    assert result["profile"] == {"name": "Power supply"}


def test_parse_single_file_without_profile(tmp_path):
    """Files without a profile field should parse without error."""
    from core.repo import parse_single_file

    yaml_file = tmp_path / "test.yaml"
    yaml_file.write_text("manufacturer: Test\nmodel: M1\n")

    result = parse_single_file(str(yaml_file))
    assert "profile" not in result


def test_parse_single_file_profile_already_dict(tmp_path):
    """Profile that is already a dict should pass through unchanged."""
    from core.repo import parse_single_file

    yaml_file = tmp_path / "test.yaml"
    yaml_file.write_text("manufacturer: Test\nmodel: M1\nprofile:\n  name: Fan\n")

    result = parse_single_file(str(yaml_file))
    assert result["profile"] == {"name": "Fan"}


def test_parse_single_file_profile_null(tmp_path):
    """Profile set to null should pass through as None."""
    from core.repo import parse_single_file

    yaml_file = tmp_path / "test.yaml"
    yaml_file.write_text("manufacturer: Test\nmodel: M1\nprofile: null\n")

    result = parse_single_file(str(yaml_file))
    assert result["profile"] is None


# ---------------------------------------------------------------------------
# get_racks_path (line 312)
# ---------------------------------------------------------------------------


class TestGetRacksPath:
    """Tests for DTLRepo.get_racks_path()."""

    def _make_repo(self):
        mock_args = MagicMock()
        mock_args.repo_url = "https://github.com/org/repo.git"
        mock_args.repo_branch = "master"
        mock_handle = MagicMock()
        with (
            patch("os.path.isdir", return_value=True),
            patch("core.repo.Repo") as MockRepo,
        ):
            mock_git_repo = MagicMock()
            mock_git_repo.remotes.origin.url = "https://github.com/org/repo.git"
            ref = MagicMock()
            ref.name = "origin/master"
            mock_git_repo.remotes.origin.refs = [ref]
            MockRepo.return_value = mock_git_repo
            return _dtl_repo(mock_args, "/tmp/repo", mock_handle)

    def test_get_racks_path_ends_with_rack_types(self):
        repo = self._make_repo()
        assert repo.get_racks_path().endswith("rack-types")


# ---------------------------------------------------------------------------
# parse_single_file generic Exception fallback (lines 231-232)
# ---------------------------------------------------------------------------


class TestParseSingleFileGenericException:
    """Tests for the generic Exception handler in parse_single_file."""

    def test_normalize_error_returns_error_string(self, tmp_path):
        from core.repo import parse_single_file

        yaml_file = tmp_path / "device.yaml"
        yaml_file.write_text("manufacturer: Cisco\nmodel: TestSwitch\n")

        with patch("core.repo.normalize_port_mappings", side_effect=RuntimeError("unexpected")):
            result = parse_single_file(str(yaml_file))

        assert isinstance(result, str)
        assert result.startswith("Error:")
        assert "unexpected" in result


# ---------------------------------------------------------------------------
# parse_files KeyboardInterrupt re-raise (lines 444-446)
# ---------------------------------------------------------------------------


class TestParseFilesKeyboardInterrupt:
    """Tests that KeyboardInterrupt during parse_files is re-raised."""

    def _make_repo(self):
        mock_args = MagicMock()
        mock_args.repo_url = "https://github.com/org/repo.git"
        mock_args.repo_branch = "master"
        mock_handle = MagicMock()
        with (
            patch("os.path.isdir", return_value=True),
            patch("core.repo.Repo") as MockRepo,
        ):
            mock_git_repo = MagicMock()
            mock_git_repo.remotes.origin.url = "https://github.com/org/repo.git"
            ref = MagicMock()
            ref.name = "origin/master"
            mock_git_repo.remotes.origin.refs = [ref]
            MockRepo.return_value = mock_git_repo
            return _dtl_repo(mock_args, "/tmp/repo", mock_handle)

    def test_keyboard_interrupt_is_reraised(self):
        import pytest

        repo = self._make_repo()

        with patch("core.repo.parse_single_file", side_effect=KeyboardInterrupt):
            with pytest.raises(KeyboardInterrupt):
                repo.parse_files(["fake_file.yaml"])


# ---------------------------------------------------------------------------
# parse_files dedup: KeyError/TypeError path (lines 461-463)
# ---------------------------------------------------------------------------


class TestParseFilesKeyErrorDedup:
    """Tests for the KeyError/TypeError dedup guard in parse_files."""

    def _make_repo(self):
        mock_args = MagicMock()
        mock_args.repo_url = "https://github.com/org/repo.git"
        mock_args.repo_branch = "master"
        mock_handle = MagicMock()
        with (
            patch("os.path.isdir", return_value=True),
            patch("core.repo.Repo") as MockRepo,
        ):
            mock_git_repo = MagicMock()
            mock_git_repo.remotes.origin.url = "https://github.com/org/repo.git"
            ref = MagicMock()
            ref.name = "origin/master"
            mock_git_repo.remotes.origin.refs = [ref]
            MockRepo.return_value = mock_git_repo
            return _dtl_repo(mock_args, "/tmp/repo", mock_handle)

    def test_item_without_manufacturer_is_included_without_dedup(self):
        """Item missing 'manufacturer' key skips dedup and is appended as-is."""
        repo = self._make_repo()
        # Return an item with no 'manufacturer' key.
        item_no_mfr = {"model": "UnknownSwitch", "src": "a.yaml"}

        with patch("core.repo.parse_single_file", return_value=item_no_mfr):
            result = repo.parse_files(["fake_file.yaml"])

        assert item_no_mfr in result


# ---------------------------------------------------------------------------
# parse_files duplicate logging (lines 471-476)
# ---------------------------------------------------------------------------


class TestParseFilesDuplicateLogging:
    """Tests for duplicate definition detection and logging in parse_files."""

    def _make_repo(self):
        mock_args = MagicMock()
        mock_args.repo_url = "https://github.com/org/repo.git"
        mock_args.repo_branch = "master"
        mock_handle = MagicMock()
        with (
            patch("os.path.isdir", return_value=True),
            patch("core.repo.Repo") as MockRepo,
        ):
            mock_git_repo = MagicMock()
            mock_git_repo.remotes.origin.url = "https://github.com/org/repo.git"
            ref = MagicMock()
            ref.name = "origin/master"
            mock_git_repo.remotes.origin.refs = [ref]
            MockRepo.return_value = mock_git_repo
            repo = _dtl_repo(mock_args, "/tmp/repo", mock_handle)
        return repo, mock_handle

    def test_duplicate_key_logs_warning_and_records_definition(self):
        """Two items with the same (manufacturer_slug, model) trigger duplicate logging."""
        repo, mock_handle = self._make_repo()

        item_a = {"manufacturer": {"slug": "cisco"}, "model": "X", "src": "a.yaml"}
        item_b = {"manufacturer": {"slug": "cisco"}, "model": "X", "src": "b.yaml"}

        with patch("core.repo.parse_single_file", side_effect=[item_a, item_b]):
            result = repo.parse_files(["a.yaml", "b.yaml"])

        # Only the first item (sorted by src) should appear in results.
        assert len(result) == 1
        # Warning must have been logged.
        logged = [call.args[0] for call in mock_handle.log.call_args_list]
        assert any("WARNING" in msg and "cisco" in msg for msg in logged)
        # Duplicate definitions recorded on repo.
        assert len(repo.duplicate_definitions) == 1
        assert repo.duplicate_definitions[0]["manufacturer"] == "cisco"
        assert repo.duplicate_definitions[0]["model"] == "X"


# ---------------------------------------------------------------------------
# resolve_slug_files
# ---------------------------------------------------------------------------


class TestRestrictedPickleLoading:
    """Tests for _RestrictedUnpickler and _safe_pickle_load security guards."""

    def test_safe_pickle_load_rejects_global_opcode(self, tmp_path):
        import pickle

        class Evil:
            def __reduce__(self):
                return (len, ([1, 2, 3],))

        path = tmp_path / "evil.pickle"
        path.write_bytes(pickle.dumps(Evil()))

        with pytest.raises(pickle.UnpicklingError, match="not permitted"):
            _safe_pickle_load(str(path))


def _write_definitions(root, *relpaths):
    """Create the definition files an index entry points at, so the disk agrees with it."""
    for relpath in relpaths:
        path = root / relpath
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("manufacturer: Test\nmodel: Test\n")


def _commit_library(root):
    """Commit everything under *root*, so the device index describes the checkout."""
    git_repo = GitRepo.init(root, initial_branch="master")
    git_repo.git.add("-A")
    git_repo.index.commit("library", author=Actor("t", "t@example.com"), committer=Actor("t", "t@example.com"))
    return git_repo


@pytest.mark.real_git
class TestResolveSlugFiles:
    """Tests for the pickle-based slug fast path."""

    def _make_repo(self):
        mock_args = MagicMock()
        mock_args.repo_url = "https://github.com/org/repo.git"
        mock_args.repo_branch = "master"
        mock_handle = MagicMock()
        with (
            patch("os.path.isdir", return_value=True),
            patch("core.repo.Repo") as MockRepo,
        ):
            mock_git_repo = MagicMock()
            mock_git_repo.remotes.origin.url = "https://github.com/org/repo.git"
            ref = MagicMock()
            ref.name = "origin/master"
            mock_git_repo.remotes.origin.refs = [ref]
            MockRepo.return_value = mock_git_repo
            return _dtl_repo(mock_args, "/tmp/repo", mock_handle)

    def test_returns_none_when_pickle_missing(self, tmp_path):
        """Returns None gracefully when the device pickle doesn't exist."""
        _commit_library(tmp_path)
        repo = self._make_repo()
        repo.repo_path = str(tmp_path)
        repo.cwd = ""
        result = repo.resolve_slug_files(["nokia-7750-sr-7s"])
        assert result is None

    def test_returns_device_files_for_matching_slug(self, tmp_path):
        """Pickle entry matches → file path appears in device_files under correct vendor."""
        import pickle

        # Build a minimal pickle
        tests_dir = tmp_path / "tests"
        tests_dir.mkdir()
        known = {("nokia-7750-sr-7s", "device-types/Nokia/7750-SR-7s.yaml")}
        (tests_dir / "known-slugs.pickle").write_bytes(pickle.dumps(known))
        _write_definitions(tmp_path, "device-types/Nokia/7750-SR-7s.yaml")

        _commit_library(tmp_path)
        repo = self._make_repo()
        repo.repo_path = str(tmp_path)
        repo.cwd = ""

        result = repo.resolve_slug_files(["nokia-7750-sr-7s"])

        assert result is not None
        assert "nokia" in result
        expected_path = str(tmp_path / "device-types" / "Nokia" / "7750-SR-7s.yaml")
        assert expected_path in result["nokia"]

    def test_substring_match(self, tmp_path):
        """Partial slug matches (substring) are found."""
        import pickle

        tests_dir = tmp_path / "tests"
        tests_dir.mkdir()
        known = {
            ("nokia-7750-sr-7s", "device-types/Nokia/7750-SR-7s.yaml"),
            ("nokia-7750-sr-12e", "device-types/Nokia/7750-SR-12e.yaml"),
            ("cisco-catalyst-9200", "device-types/Cisco/Catalyst-9200.yaml"),
        }
        (tests_dir / "known-slugs.pickle").write_bytes(pickle.dumps(known))
        _write_definitions(tmp_path, *(relpath for _, relpath in known))

        _commit_library(tmp_path)
        repo = self._make_repo()
        repo.repo_path = str(tmp_path)
        repo.cwd = ""

        result = repo.resolve_slug_files(["7750-sr"])

        assert result is not None
        assert "nokia" in result
        assert len(result["nokia"]) == 2
        assert "cisco" not in result

    def test_no_match_returns_empty_dict(self, tmp_path):
        """No matching slug returns an empty dict (not None)."""
        import pickle

        tests_dir = tmp_path / "tests"
        tests_dir.mkdir()
        known = {("cisco-catalyst-9200", "device-types/Cisco/Catalyst-9200.yaml")}
        (tests_dir / "known-slugs.pickle").write_bytes(pickle.dumps(known))

        _commit_library(tmp_path)
        repo = self._make_repo()
        repo.repo_path = str(tmp_path)
        repo.cwd = ""

        result = repo.resolve_slug_files(["nokia-7750-sr-7s"])

        assert result is not None
        assert result == {}

    def test_corrupted_device_pickle_returns_none(self, tmp_path):
        tests_dir = tmp_path / "tests"
        tests_dir.mkdir()
        (tests_dir / "known-slugs.pickle").write_bytes(b"not-a-pickle")

        _commit_library(tmp_path)
        repo = self._make_repo()
        repo.repo_path = str(tmp_path)
        repo.cwd = ""

        assert repo.resolve_slug_files(["nokia"]) is None

    def test_short_device_relpath_is_skipped(self, tmp_path):
        import pickle

        tests_dir = tmp_path / "tests"
        tests_dir.mkdir()
        (tests_dir / "known-slugs.pickle").write_bytes(pickle.dumps({("nokia-7750-sr-7s", "device-types/Nokia.yaml")}))

        _commit_library(tmp_path)
        repo = self._make_repo()
        repo.repo_path = str(tmp_path)
        repo.cwd = ""

        result = repo.resolve_slug_files(["7750-sr"])

        assert result == {}


class TestIndexLoaders:
    """Tests for the format-dispatching index loaders and path resolver."""

    def test_resolve_prefers_json_over_pickle(self, tmp_path):
        (tmp_path / "known-slugs.json").write_text("[]")
        (tmp_path / "known-slugs.pickle").write_bytes(b"x")
        assert _resolve_index_path(str(tmp_path), "known-slugs").endswith("known-slugs.json")

    def test_resolve_falls_back_to_pickle(self, tmp_path):
        (tmp_path / "known-slugs.pickle").write_bytes(b"x")
        assert _resolve_index_path(str(tmp_path), "known-slugs").endswith("known-slugs.pickle")

    def test_resolve_returns_none_when_absent(self, tmp_path):
        assert _resolve_index_path(str(tmp_path), "known-slugs") is None

    def test_safe_json_load_reads_pairs(self, tmp_path):
        path = tmp_path / "known-slugs.json"
        path.write_text('[["nokia-7750", "device-types/Nokia/7750.yaml"]]')
        data = _safe_json_load(str(path))
        assert data == [["nokia-7750", "device-types/Nokia/7750.yaml"]]

    def test_safe_json_load_rejects_bad_shape(self, tmp_path):
        path = tmp_path / "known-slugs.json"
        path.write_text('[["only-one-element"]]')
        with pytest.raises(ValueError, match="Unexpected item shape"):
            _safe_json_load(str(path))

    def test_safe_index_load_dispatches_on_extension(self, tmp_path):
        import pickle

        json_path = tmp_path / "a.json"
        json_path.write_text('[["x", "y"]]')
        pickle_path = tmp_path / "a.pickle"
        pickle_path.write_bytes(pickle.dumps({("p", "q")}))
        assert _safe_index_load(str(json_path)) == [["x", "y"]]
        assert _safe_index_load(str(pickle_path)) == {("p", "q")}


@pytest.mark.real_git
class TestResolveSlugFilesJson:
    """Tests for the JSON slug fast path (current upstream format)."""

    def _make_repo(self):
        return TestResolveSlugFiles._make_repo(self)

    def _write_json(self, tests_dir, stem, entries):
        import json

        (tests_dir / f"{stem}.json").write_text(json.dumps([list(e) for e in entries]))

    def test_returns_device_files_for_matching_slug(self, tmp_path):
        tests_dir = tmp_path / "tests"
        tests_dir.mkdir()
        self._write_json(tests_dir, "known-slugs", [("nokia-7750-sr-7s", "device-types/Nokia/7750-SR-7s.yaml")])
        _write_definitions(tmp_path, "device-types/Nokia/7750-SR-7s.yaml")

        _commit_library(tmp_path)
        repo = self._make_repo()
        repo.repo_path = str(tmp_path)
        repo.cwd = ""

        result = repo.resolve_slug_files(["nokia-7750-sr-7s"])

        assert result is not None
        expected_path = str(tmp_path / "device-types" / "Nokia" / "7750-SR-7s.yaml")
        assert expected_path in result["nokia"]

    def test_json_preferred_over_pickle(self, tmp_path):
        """When both formats exist, JSON wins — pickle here would yield a different match."""
        import pickle

        tests_dir = tmp_path / "tests"
        tests_dir.mkdir()
        self._write_json(tests_dir, "known-slugs", [("nokia-7750-sr-7s", "device-types/Nokia/7750-SR-7s.yaml")])
        (tests_dir / "known-slugs.pickle").write_bytes(
            pickle.dumps({("other-slug", "device-types/Nokia/7750-SR-7s.yaml")})
        )
        _write_definitions(tmp_path, "device-types/Nokia/7750-SR-7s.yaml")

        _commit_library(tmp_path)
        repo = self._make_repo()
        repo.repo_path = str(tmp_path)
        repo.cwd = ""

        assert "nokia" in repo.resolve_slug_files(["nokia"])
        assert repo.resolve_slug_files(["other-slug"]) == {}

    def test_corrupted_device_json_returns_none(self, tmp_path):
        tests_dir = tmp_path / "tests"
        tests_dir.mkdir()
        (tests_dir / "known-slugs.json").write_text("{not valid json")

        _commit_library(tmp_path)
        repo = self._make_repo()
        repo.repo_path = str(tmp_path)
        repo.cwd = ""

        assert repo.resolve_slug_files(["nokia"]) is None


@pytest.mark.real_git
class TestDeviceIndexAgainstTheCheckout:
    """The device index describes the commit that last wrote it, so later changes must be parsed."""

    def _library(self, root):
        import json

        (root / "tests").mkdir(parents=True)
        (root / "tests" / "known-slugs.json").write_text(
            json.dumps(
                [["acme-old-box", "device-types/Acme/old-box.yaml"], ["acme-other", "device-types/Acme/other.yaml"]]
            )
        )
        for name, slug in (("old-box", "acme-old-box"), ("other", "acme-other")):
            path = root / "device-types" / "Acme" / f"{name}.yaml"
            path.parent.mkdir(parents=True, exist_ok=True)
            if path.is_symlink():
                continue
            path.write_text(f"manufacturer: Acme\nmodel: {name}\nslug: {slug}\n")
        return _commit_library(root)

    def _resolve(self, root, slugs):
        repo = TestResolveSlugFiles._make_repo(self)
        repo.repo_path = str(root)
        repo.cwd = ""
        return repo.resolve_slug_files(slugs)

    def test_an_unchanged_indexed_file_that_does_not_match_is_not_selected(self, tmp_path):
        self._library(tmp_path)

        assert self._resolve(tmp_path, ["old-box"]) == {"acme": [str(tmp_path / "device-types/Acme/old-box.yaml")]}

    def test_an_uncommitted_slug_change_is_selected(self, tmp_path):
        self._library(tmp_path)
        (tmp_path / "device-types/Acme/old-box.yaml").write_text("manufacturer: Acme\nmodel: Box\nslug: acme-new\n")

        assert self._resolve(tmp_path, ["acme-new"]) == {"acme": [str(tmp_path / "device-types/Acme/old-box.yaml")]}

    def test_an_inherited_git_work_tree_does_not_hide_a_change(self, tmp_path, monkeypatch):
        """A hook runner can export GIT_DIR and GIT_WORK_TREE for another checkout."""
        target, foreign = tmp_path / "target", tmp_path / "foreign"
        self._library(target)
        self._library(foreign)
        (target / "device-types/Acme/old-box.yaml").write_text("manufacturer: Acme\nmodel: Box\nslug: acme-new\n")
        monkeypatch.setenv("GIT_DIR", str(foreign / ".git"))
        monkeypatch.setenv("GIT_WORK_TREE", str(foreign))

        assert self._resolve(target, ["acme-new"]) == {"acme": [str(target / "device-types/Acme/old-box.yaml")]}

    def test_a_slug_change_committed_after_the_index_is_selected(self, tmp_path):
        git_repo = self._library(tmp_path)
        (tmp_path / "device-types/Acme/other.yaml").write_text("manufacturer: Acme\nmodel: Other\nslug: acme-new\n")
        git_repo.index.add(["device-types/Acme/other.yaml"])
        git_repo.index.commit("fork edit", author=Actor("t", "t@example.com"), committer=Actor("t", "t@example.com"))

        assert self._resolve(tmp_path, ["acme-new"]) == {"acme": [str(tmp_path / "device-types/Acme/other.yaml")]}

    def test_an_index_that_differs_from_its_commit_is_not_used(self, tmp_path):
        self._library(tmp_path)
        (tmp_path / "tests" / "known-slugs.json").write_text("[]")

        assert self._resolve(tmp_path, ["old-box"]) is None

    def test_a_checkout_that_is_not_a_git_work_tree_is_not_compared(self, tmp_path):
        self._library(tmp_path)
        import shutil

        shutil.rmtree(tmp_path / ".git")

        assert self._resolve(tmp_path, ["old-box"]) is None

    def test_a_shallow_clone_is_not_compared(self, tmp_path):
        self._library(tmp_path / "source")
        GitRepo.clone_from(f"file://{tmp_path / 'source'}", tmp_path / "shallow", depth=1)

        assert self._resolve(tmp_path / "shallow", ["old-box"]) is None

    def test_a_symlinked_definition_is_always_selected(self, tmp_path):
        target = tmp_path / "shared" / "other.yaml"
        target.parent.mkdir()
        target.write_text("manufacturer: Acme\nmodel: Other\nslug: acme-other\n")
        (tmp_path / "device-types/Acme").mkdir(parents=True)
        (tmp_path / "device-types/Acme/other.yaml").symlink_to("../../shared/other.yaml")
        self._library(tmp_path)
        target.write_text("manufacturer: Acme\nmodel: Other\nslug: acme-new\n")

        assert self._resolve(tmp_path, ["acme-new"]) == {"acme": [str(tmp_path / "device-types/Acme/other.yaml")]}

    def test_a_definition_under_a_symlinked_directory_is_always_selected(self, tmp_path):
        shared = tmp_path / "shared" / "Acme"
        shared.mkdir(parents=True)
        (tmp_path / "device-types").mkdir()
        (tmp_path / "device-types/Acme").symlink_to("../shared/Acme")
        self._library(tmp_path)
        (shared / "other.yaml").write_text("manufacturer: Acme\nmodel: Other\nslug: acme-new\n")

        selected = self._resolve(tmp_path, ["acme-new"])["acme"]
        assert sorted(selected) == [str(tmp_path / f"device-types/Acme/{n}.yaml") for n in ("old-box", "other")]

    def test_a_local_library_runs_no_git_and_does_not_use_the_index(self, tmp_path):
        self._library(tmp_path)
        repo = _dtl_repo(MagicMock(repo_url="local", repo_branch="master"), str(tmp_path), LogHandler(False))

        with patch("core.repo.Repo", side_effect=AssertionError("git must not run")):
            assert repo.resolve_slug_files(["old-box"]) is None

    def test_a_repo_path_with_glob_characters_lists_its_files(self, tmp_path):
        root = tmp_path / "lib[local]"
        self._library(root)

        assert self._resolve(root, ["old-box"]) == {"acme": [str(root / "device-types/Acme/old-box.yaml")]}


class TestReachedThroughLink:
    """The link check compares native paths, so a POSIX index relpath matches on Windows too."""

    def test_a_plain_windows_path_is_not_a_link(self, monkeypatch):
        import ntpath

        monkeypatch.setattr(os, "path", ntpath)
        abs_path = r"C:\dtl\device-types\Acme\other.yaml"

        assert not _reached_through_link(abs_path, r"C:\dtl", "device-types/Acme/other.yaml")

    def test_a_windows_path_that_resolves_elsewhere_is_a_link(self, monkeypatch):
        import ntpath

        monkeypatch.setattr(os, "path", ntpath)

        assert _reached_through_link(r"C:\shared\other.yaml", r"C:\dtl", "device-types/Acme/other.yaml")

    def test_a_windows_path_that_differs_only_in_case_is_a_link(self, monkeypatch):
        """A case-sensitive directory can hold both names, so only an exact match is safe to trust."""
        import ntpath

        monkeypatch.setattr(os, "path", ntpath)
        abs_path = r"C:\dtl\DEVICE-TYPES\Acme\other.yaml"

        assert _reached_through_link(abs_path, r"C:\dtl", "device-types/Acme/other.yaml")


class TestAnExplicitlyEmptyStanza:
    """`port-mappings: []` is an author saying "none", which is not the same as saying nothing."""

    def test_an_empty_stanza_clears_every_front_port_mapping(self):
        """Without _mappings: [] the change detector cannot express removing a mapping."""
        from core.repo import normalize_port_mappings

        data = {
            "front-ports": [{"name": "FP1", "type": "8p8c"}, {"name": "FP2", "type": "8p8c"}],
            "rear-ports": [{"name": "RP1", "type": "8p8c", "positions": 2}],
            "port-mappings": [],
        }

        assert normalize_port_mappings(data) is None
        assert data["front-ports"][0]["_mappings"] == []
        assert data["front-ports"][1]["_mappings"] == []

    def test_an_empty_stanza_beside_an_inline_linkage_is_a_conflict(self):
        """Silently preferring the inline linkage ignores the newer, explicit statement."""
        from core.repo import normalize_port_mappings

        data = {
            "front-ports": [{"name": "FP1", "type": "8p8c", "rear_port": "RP1"}],
            "rear-ports": [{"name": "RP1", "type": "8p8c", "positions": 1}],
            "port-mappings": [],
        }

        result = normalize_port_mappings(data)

        assert result is not None, "an empty stanza beside an inline linkage must not pass silently"
        assert result.startswith("Error:"), result

    def test_no_stanza_at_all_still_leaves_mappings_unmanaged(self):
        """An absent key must keep meaning "no opinion", or every file would clear its mappings."""
        from core.repo import normalize_port_mappings

        data = {"front-ports": [{"name": "FP1", "type": "8p8c"}], "rear-ports": []}

        assert normalize_port_mappings(data) is None
        assert "_mappings" not in data["front-ports"][0]


class TestAStanzaThatDoesNotListAFrontPort:
    """A stanza speaks for the whole file, so a port it omits has no mapping."""

    def test_a_nonempty_stanza_clears_an_omitted_front_port_mapping(self):
        from types import SimpleNamespace

        from core.change_detector import ChangeDetector

        data = yaml.safe_load("""
front-ports:
  - {name: FP1, type: 8p8c}
  - {name: FP2, type: 8p8c}
rear-ports:
  - {name: RP1, type: 8p8c}
  - {name: RP2, type: 8p8c}
port-mappings:
  - {front_port: FP1, rear_port: RP1}
""")

        assert normalize_port_mappings(data) is None
        assert data["front-ports"][0]["_mappings"] == [
            {"rear_port": "RP1", "front_port_position": 1, "rear_port_position": 1}
        ]
        assert data["front-ports"][1]["_mappings"] == []

        existing = SimpleNamespace(
            name="FP2",
            _mappings_canonical=[{"rear_port_name": "RP2", "front_port_position": 1, "rear_port_position": 1}],
        )
        detector = ChangeDetector(SimpleNamespace(), LogHandler(False))
        changes = detector._compare_component_properties(
            data["front-ports"][1], existing, ["_mappings"], comp_type="front-ports"
        )
        assert len(changes) == 1
        assert changes[0].property_name == "_mappings"
        assert changes[0].old_value == {("RP2", 1, 1)}
        assert changes[0].new_value == set()

    def test_a_half_migrated_file_errors_before_assigning_mappings(self):
        data = yaml.safe_load("""
front-ports:
  - {name: FP1, type: 8p8c, rear_port: RP1}
  - {name: FP2, type: 8p8c}
rear-ports:
  - {name: RP1, type: 8p8c}
  - {name: RP2, type: 8p8c}
port-mappings:
  - {front_port: FP2, rear_port: RP2}
""")

        assert normalize_port_mappings(data) == (
            "Error: front port 'FP1' declares an inline rear_port but the port-mappings "
            "stanza does not list it; the stanza is authoritative, so add 'FP1' to it "
            "or remove the inline rear_port keys"
        )
        assert all("_mappings" not in port for port in data["front-ports"])

    def test_an_inline_linkage_the_stanza_omits_names_the_stanza_as_authoritative(self):
        """The old wording blamed a conflict against a stanza that never mentioned the port."""
        from core.repo import normalize_port_mappings

        data = {
            "front-ports": [
                {"name": "FP1", "type": "8p8c", "rear_port": "RP1"},
                {"name": "FP2", "type": "8p8c"},
            ],
            "rear-ports": [
                {"name": "RP1", "type": "8p8c", "positions": 1},
                {"name": "RP2", "type": "8p8c", "positions": 1},
            ],
            "port-mappings": [{"front_port": "FP2", "rear_port": "RP2"}],
        }

        result = normalize_port_mappings(data)

        assert result is not None, "an inline linkage the stanza omits must not pass silently"
        assert "conflicting mapping definitions" not in result, result
        assert "FP1" in result, result
        assert "does not list it" in result, result

    def test_a_disagreement_on_a_shared_front_port_still_reads_as_a_conflict(self):
        """Both formats naming one port differently is a real conflict, not an omission."""
        from core.repo import normalize_port_mappings

        data = {
            "front-ports": [{"name": "FP1", "type": "8p8c", "rear_port": "RP1"}],
            "rear-ports": [
                {"name": "RP1", "type": "8p8c", "positions": 1},
                {"name": "RP2", "type": "8p8c", "positions": 1},
            ],
            "port-mappings": [{"front_port": "FP1", "rear_port": "RP2"}],
        }

        result = normalize_port_mappings(data)

        assert result is not None
        assert "conflicting mapping definitions" in result, result

    def test_a_stanza_may_add_a_port_the_inline_format_never_linked(self):
        """The half-finished migration the two formats exist to allow: both are kept."""
        from core.repo import normalize_port_mappings

        data = {
            "front-ports": [
                {"name": "FP1", "type": "8p8c", "rear_port": "RP1"},
                {"name": "FP2", "type": "8p8c"},
            ],
            "rear-ports": [
                {"name": "RP1", "type": "8p8c", "positions": 1},
                {"name": "RP2", "type": "8p8c", "positions": 1},
            ],
            "port-mappings": [
                {"front_port": "FP1", "rear_port": "RP1"},
                {"front_port": "FP2", "rear_port": "RP2"},
            ],
        }

        assert normalize_port_mappings(data) is None
        assert data["front-ports"][0]["_mappings"] == [
            {"rear_port": "RP1", "front_port_position": 1, "rear_port_position": 1}
        ]
        assert data["front-ports"][1]["_mappings"] == [
            {"rear_port": "RP2", "front_port_position": 1, "rear_port_position": 1}
        ]
