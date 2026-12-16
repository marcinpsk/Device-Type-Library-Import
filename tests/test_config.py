"""Tests for configuration resolution."""

import os
import pathlib
import re
import subprocess
import sys

import pytest

from core.config import EnvironmentVariableError, resolve_run_config

_ROOT = pathlib.Path(__file__).resolve().parent.parent
_ENTRY = _ROOT / "nb-dt-import.py"


def _resolve(**env):
    """Resolve a config from an explicit environment, so the ambient one cannot change the answer."""
    return resolve_run_config(argv=[], env={"NETBOX_URL": "http://netbox.local", "NETBOX_TOKEN": "token", **env})


def _run_cli(*argv, **env_overrides):
    """Run the real CLI in a fresh process and return the completed process."""
    env = {
        **os.environ,
        "NETBOX_URL": "http://netbox.invalid",
        "NETBOX_TOKEN": "token",
        **env_overrides,
    }
    return subprocess.run(
        [sys.executable, str(_ENTRY), *argv],
        capture_output=True,
        text=True,
        env=env,
        cwd=_ROOT,
        timeout=60,
    )


class TestConfigurationIsNotReadAtImport:
    """Reading the environment at import time makes unrelated values fatal too early."""

    def test_help_survives_an_invalid_value_it_never_reads(self):
        """--help asks the parser a question, so no environment value should be able to answer it."""
        result = _run_cli("--help", GRAPHQL_PAGE_SIZE="abc")

        assert result.returncode == 0, result.stderr
        assert "usage: nb-dt-import.py" in result.stdout

    @pytest.mark.parametrize("variable", ["GRAPHQL_PAGE_SIZE", "PRELOAD_THREADS"])
    def test_an_invalid_value_is_reported_without_a_traceback(self, variable, monkeypatch):
        """The value is a user mistake, so it deserves a message rather than a stack trace."""
        # Empty inherited values prevent load_dotenv from hiding a missing helper default.
        monkeypatch.setenv("NETBOX_URL", "")
        monkeypatch.setenv("NETBOX_TOKEN", "")
        result = _run_cli(**{variable: "abc"})

        assert result.returncode != 0
        combined = result.stdout + result.stderr
        assert "Traceback" not in combined, combined
        assert variable in combined


@pytest.mark.parametrize("value", ["true", "TRUE", " True ", "1", "yes", "YES"])
def test_ignore_ssl_errors_accepts_common_true_values(value):
    """Boolean environment values are trimmed and parsed without case sensitivity."""
    assert _resolve(IGNORE_SSL_ERRORS=value).ignore_ssl_errors is True


@pytest.mark.parametrize("value", ["false", "FALSE", " False ", "0", "no", "NO"])
def test_ignore_ssl_errors_accepts_common_false_values(value):
    """Common false values preserve the secure default."""
    assert _resolve(IGNORE_SSL_ERRORS=value).ignore_ssl_errors is False


class TestOptionalVariablesUseTheirDefault:
    """README marks REPO_URL optional with a default, so demanding it contradicts the default."""

    def test_an_absent_repo_url_does_not_stop_the_run(self, monkeypatch):
        """An invalid numeric value stops this after resolution but before any network request."""
        monkeypatch.setenv("NETBOX_URL", "")
        monkeypatch.setenv("NETBOX_TOKEN", "")
        result = _run_cli("--export-diff", REPO_URL="", GRAPHQL_PAGE_SIZE="invalid")
        combined = result.stdout + result.stderr

        assert result.returncode != 0
        assert "GRAPHQL_PAGE_SIZE" in combined
        assert 'Environment variable "REPO_URL" is not set' not in combined
        assert 'Environment variable "NETBOX_URL" is not set' not in combined


class TestRequiredVariables:
    """Required environment values fail with a typed configuration error."""

    def test_one_missing_variable_uses_the_catalogue_error(self):
        with pytest.raises(
            EnvironmentVariableError, match=re.escape('Environment variable "NETBOX_TOKEN" is not set.')
        ):
            resolve_run_config(argv=[], env={"NETBOX_URL": "http://netbox.local"})

    def test_all_missing_variables_use_one_typed_error(self):
        with pytest.raises(EnvironmentVariableError) as exc_info:
            resolve_run_config(argv=[], env={})

        assert str(exc_info.value) == (
            'Environment variable "NETBOX_URL" is not set.\n'
            'Environment variable "NETBOX_TOKEN" is not set.\n\n'
            "Required: NETBOX_URL, NETBOX_TOKEN"
        )


class TestRepoPathHasOneResolution:
    """Whoever re-derives this path by hand gets a different one, and reads a directory with no schema."""

    @pytest.mark.parametrize("value", [None, "", "   "])
    def test_an_unusable_repo_path_falls_back_to_the_default(self, value):
        """A blank value is what an .env line with nothing after the '=' produces."""
        config = _resolve() if value is None else _resolve(REPO_PATH=value)

        assert config.repo_path == str(_ROOT / "repo")

    def test_an_explicit_repo_path_is_taken_as_given(self, tmp_path):
        config = _resolve(REPO_PATH=str(tmp_path))

        assert config.repo_path == str(tmp_path)


class TestLocalRepoUrlIgnoresTheBranch:
    """REPO_URL=local checks out nothing, so a REPO_BRANCH set beside it silently does nothing."""

    def test_a_branch_set_beside_the_sentinel_is_reported_as_ignored(self):
        config = _resolve(REPO_URL="local", REPO_BRANCH="feature")

        assert any("REPO_BRANCH" in notice for notice in config.notices), config.notices

    def test_the_sentinel_alone_needs_no_notice(self):
        config = _resolve(REPO_URL="local")

        assert not any("REPO_BRANCH" in notice for notice in config.notices), config.notices

    def test_a_branch_set_beside_a_real_url_needs_no_notice(self):
        config = _resolve(REPO_URL="https://example.com/repo.git", REPO_BRANCH="feature")

        assert not any("REPO_BRANCH" in notice for notice in config.notices), config.notices


class TestInsecureNetboxUrlIsReported:
    """The API token travels in an Authorization header, so cleartext transport leaks it."""

    @pytest.mark.parametrize(
        "url",
        [
            "http://netbox.example.com",
            "http://netbox.example.com:8000/",
            "http://10.0.0.5:8000",
        ],
    )
    def test_http_to_a_remote_host_is_reported(self, url):
        config = _resolve(NETBOX_URL=url)

        assert any("NETBOX_URL" in notice for notice in config.notices), config.notices

    @pytest.mark.parametrize(
        "url",
        [
            "http://localhost:8000",
            "http://127.0.0.1:8000/",
            "http://[::1]:8000",
        ],
    )
    def test_http_to_loopback_needs_no_notice(self, url):
        """A loopback URL never leaves the host, and the integration tests rely on it."""
        config = _resolve(NETBOX_URL=url)

        assert not any("NETBOX_URL" in notice for notice in config.notices), config.notices

    def test_https_needs_no_notice(self):
        config = _resolve(NETBOX_URL="https://netbox.example.com")

        assert not any("NETBOX_URL" in notice for notice in config.notices), config.notices


class TestCleartextCheckMatchesWhatRequestsWillDo:
    """The notice is worthless if the URL it parses is not the URL the token is sent to."""

    def test_a_backslash_authority_is_not_treated_as_loopback(self):
        """The host reads as localhost here, but requests targets the address before the backslash."""
        config = _resolve(NETBOX_URL="http://198.18.0.1\\@localhost")

        assert any("NETBOX_URL" in notice for notice in config.notices), config.notices

    def test_an_unparseable_url_is_reported_not_raised(self):
        """Urlparse raises on some authorities; an advisory notice must not abort the run."""
        config = _resolve(NETBOX_URL="http://user[foo]@198.18.0.1")

        assert any("NETBOX_URL" in notice for notice in config.notices), config.notices


_BASE_ENV = {"NETBOX_URL": "http://netbox.local", "NETBOX_TOKEN": "token"}


class TestExcludeVendors:
    """EXCLUDE_VENDORS keeps vendors out of an import without listing every other vendor."""

    def test_the_environment_list_is_reduced_to_slugs(self):
        assert _resolve(EXCLUDE_VENDORS="Dahua, i-PRO,Arecont Vision").exclude_vendors == (
            "dahua",
            "i-pro",
            "arecont-vision",
        )

    def test_the_option_replaces_the_environment_list(self):
        config = resolve_run_config(
            argv=["--exclude-vendors", "Hikvision", "AXIS"], env={**_BASE_ENV, "EXCLUDE_VENDORS": "Dahua"}
        )
        assert config.exclude_vendors == ("hikvision", "axis")

    def test_export_diff_ignores_the_environment_list_and_says_so(self):
        config = resolve_run_config(argv=["--export-diff"], env={**_BASE_ENV, "EXCLUDE_VENDORS": "Dahua"})
        assert config.exclude_vendors == ()
        assert any("EXCLUDE_VENDORS" in notice for notice in config.notices)

    def test_export_diff_refuses_the_option(self, capsys):
        with pytest.raises(SystemExit):
            resolve_run_config(argv=["--export-diff", "--exclude-vendors", "Dahua"], env=_BASE_ENV)
        assert "--exclude-vendors is an import-only flag" in capsys.readouterr().err

    @pytest.mark.parametrize("name", ["Straße", "Arecont Vision", "i-PRO", "Cisco"])
    def test_vendor_names_reduce_to_the_slug_that_discovery_gives_their_folder(self, name):
        """Discovery matches folders by slug, so a filter reduced another way misses the folder."""
        from core.repo import DTLRepo

        folder_slug = DTLRepo.slug_format(None, name)
        config = resolve_run_config(argv=["--vendors", name, "--exclude-vendors", name], env=_BASE_ENV)
        assert config.vendors == (folder_slug,)
        assert config.exclude_vendors == (folder_slug,)
