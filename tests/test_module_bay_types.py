"""Tests for module bay type reference resolution.

Driven through the public interface (``ids_for`` / ``identities_for``) against catalog files
the tests write themselves and a real ``pynetbox`` client talking HTTP to a local server.
Nothing here is mocked: the client serialises, filters and paginates for real, which is
where the semantics that matter actually live.
"""

import pytest
from helpers import FakeNetBox, write_module_bay_type

from core.module_bay_types import ModuleBayCatalogError, ModuleBayTypeCatalog, ModuleBayTypeError


class Handle:
    """Capture what the catalog logs."""

    def __init__(self):
        """Start with no recorded lines."""
        self.lines = []

    def log(self, message):
        """Record one line."""
        self.lines.append(message)

    def verbose_log(self, message):
        """Record one verbose line."""
        self.lines.append(message)


DEFAULT_MANUFACTURERS = (
    {"id": 1, "name": "Juniper", "slug": "juniper"},
    {"id": 2, "name": "Cisco", "slug": "cisco"},
    {"id": 3, "name": "Nokia", "slug": "nokia"},
)


@pytest.fixture
def library(tmp_path):
    """Write the catalog the resolution tests resolve against, and return its root.

    QSFP-DD is defined twice on purpose, by Juniper and by Generic, so the owner-scope
    rule has two candidates to choose between.
    """
    root = tmp_path / "library"
    write_module_bay_type(root, "Juniper", "mx304-re", "MX304-RE", "Juniper MX304 routing-engine slot compatibility")
    write_module_bay_type(root, "Juniper", "mx304-lmic", "MX304-LMIC", "Juniper MX304 LMIC slot compatibility")
    write_module_bay_type(root, "Juniper", "qsfp-dd", "QSFP-DD", "Juniper MX304 QSFP-DD cage")
    write_module_bay_type(root, "Generic", "qsfp-dd", "QSFP-DD", "QSFP-DD pluggable transceiver form factor")
    return root


@pytest.fixture
def catalog(library):
    """Build a catalog wired to a real pynetbox client and a local NetBox-shaped server."""
    servers = []

    def _make(module_bay_types=(), manufacturers=None, root=None, handle=None):
        server = FakeNetBox(
            manufacturers=DEFAULT_MANUFACTURERS if manufacturers is None else manufacturers,
            module_bay_types=module_bay_types,
        )
        servers.append(server)
        return ModuleBayTypeCatalog(server.api(), str(root or library), handle or Handle()), server

    yield _make
    for server in servers:
        server.close()


@pytest.mark.real_http
class TestResolution:
    """Names resolve to ids, in the owning manufacturer's scope and then among unscoped bay types."""

    def test_resolves_in_owner_manufacturer_scope(self, catalog):
        cat, server = catalog()
        ids = cat.ids_for("juniper", ["MX304-RE"])
        assert len(ids) == 1
        created = server.sent("POST", "module_bay_types")
        assert created == [
            {
                "name": "MX304-RE",
                "slug": "mx304-re",
                "manufacturer": 1,
                "description": "Juniper MX304 routing-engine slot compatibility",
            }
        ]

    def test_falls_back_to_the_unscoped_entry_for_another_manufacturer(self, catalog):
        """A Cisco optic reaches the Generic form factor, which needs no manufacturer in NetBox."""
        cat, server = catalog()
        assert len(cat.ids_for("cisco", ["QSFP-DD"])) == 1
        assert not server.sent("POST", "manufacturers")

    def test_owner_scope_wins_over_generic(self, catalog):
        """Juniper and Generic both define QSFP-DD, and a Juniper reference means Juniper's."""
        cat, server = catalog()
        cat.ids_for("juniper", ["QSFP-DD"])
        created = server.sent("POST", "module_bay_types")
        assert [p["manufacturer"] for p in created] == [1]
        assert not server.sent("POST", "manufacturers")

    def test_existing_object_is_reused_not_recreated(self, catalog):
        cat, server = catalog(
            module_bay_types=[{"id": 77, "name": "MX304-RE", "slug": "mx304-re", "manufacturer": {"id": 1}}]
        )
        assert cat.ids_for("juniper", ["MX304-RE"]) == [77]
        assert not server.sent("POST", "module_bay_types")

    def test_repeated_resolution_is_cached(self, catalog):
        cat, server = catalog()
        first = cat.ids_for("juniper", ["MX304-RE"])
        before = len(server.requests)

        assert cat.ids_for("juniper", ["MX304-RE"]) == first
        assert len(first) == 1, "an empty result would make the request count meaningless"
        assert len(server.requests) == before

    def test_order_is_not_meaningful(self, catalog):
        cat, _ = catalog()
        a = cat.ids_for("juniper", ["MX304-RE", "MX304-LMIC"])
        b = cat.ids_for("juniper", ["MX304-LMIC", "MX304-RE"])
        assert len(a) == 2
        assert sorted(a) == sorted(b)


@pytest.mark.real_http
class TestUnscopedBayTypes:
    """NetBox's own YAML import finds an industry-standard bay type only when it has no manufacturer."""

    def test_a_generic_entry_is_created_without_a_manufacturer(self, catalog):
        cat, server = catalog()
        cat.ids_for("cisco", ["QSFP-DD"])
        assert server.sent("POST", "module_bay_types") == [
            {
                "name": "QSFP-DD",
                "slug": "qsfp-dd",
                "manufacturer": None,
                "description": "QSFP-DD pluggable transceiver form factor",
            }
        ]

    def test_a_generic_entry_has_the_unscoped_identity(self, catalog):
        cat, _ = catalog()
        assert cat.identities_for("cisco", ["QSFP-DD"]) == frozenset({(None, "qsfp-dd")})

    def test_a_generic_folder_entry_without_a_manufacturer_resolves(self, tmp_path, catalog):
        write_module_bay_type(tmp_path, None, "sfp-plus", "SFP+")
        cat, server = catalog(root=tmp_path)
        assert cat.identities_for("cisco", ["SFP+"]) == frozenset({(None, "sfp-plus")})
        cat.ids_for("cisco", ["SFP+"])
        assert server.sent("POST", "module_bay_types") == [{"name": "SFP+", "slug": "sfp-plus", "manufacturer": None}]

    def test_a_file_in_the_catalog_root_is_not_read(self, tmp_path, catalog):
        write_module_bay_type(tmp_path, "Juniper", "mx304-re", "MX304-RE")
        (tmp_path / "module-bay-types" / "sfp-plus.yaml").write_text("name: SFP+\nslug: sfp-plus\n", encoding="utf-8")
        cat, _ = catalog(root=tmp_path)
        with pytest.raises(ModuleBayTypeError, match="SFP"):
            cat.identities_for("cisco", ["SFP+"])

    def test_the_existing_unscoped_object_is_reused(self, catalog):
        cat, server = catalog(
            module_bay_types=[
                {"id": 5, "name": "QSFP-DD", "slug": "qsfp-dd", "manufacturer": {"id": 2, "slug": "cisco"}},
                {"id": 6, "name": "QSFP-DD", "slug": "qsfp-dd", "manufacturer": None},
            ]
        )
        assert cat.ids_for("nokia", ["QSFP-DD"]) == [6]
        assert not server.sent("POST", "module_bay_types")

    def test_an_unscoped_entry_resolves_when_netbox_has_no_generic_manufacturer(self, catalog):
        """NetBox refuses a manufacturer slug filter that names no manufacturer, so the twin check must not send one."""
        cat, server = catalog()
        assert not any(m["slug"] == "generic" for m in server.collection("manufacturers"))
        assert len(cat.ids_for("cisco", ["QSFP-DD"])) == 1
        assert [p["manufacturer"] for p in server.sent("POST", "module_bay_types")] == [None]
        assert not server.sent("POST", "manufacturers")

    def test_a_generic_object_in_netbox_is_reported_and_not_duplicated(self, catalog):
        """Templates would move to a new object while device bays keep the old one, so installs would fail."""
        handle = Handle()
        generic = {"id": 9, "name": "Generic", "slug": "generic"}
        cat, server = catalog(
            module_bay_types=[{"id": 8, "name": "QSFP-DD", "slug": "generic-qsfp-dd", "manufacturer": generic}],
            manufacturers=(*DEFAULT_MANUFACTURERS, generic),
            handle=handle,
        )
        for _ in range(2):
            with pytest.raises(ModuleBayTypeError, match="Generic") as exc:
                cat.ids_for("cisco", ["QSFP-DD"])
        assert "no manufacturer" in str(exc.value)
        assert "set its slug to 'qsfp-dd'" in str(exc.value), "the catalog slug check refuses the old slug"
        assert not server.sent("POST", "module_bay_types")
        assert len([line for line in handle.lines if "QSFP-DD" in line]) == 1

    def test_a_generic_object_with_the_catalog_slug_needs_only_the_manufacturer_removed(self, catalog):
        generic = {"id": 9, "name": "Generic", "slug": "generic"}
        cat, _ = catalog(
            module_bay_types=[{"id": 8, "name": "QSFP-DD", "slug": "qsfp-dd", "manufacturer": generic}],
            manufacturers=(*DEFAULT_MANUFACTURERS, generic),
        )
        with pytest.raises(ModuleBayTypeError, match="remove the manufacturer") as exc:
            cat.ids_for("cisco", ["QSFP-DD"])
        assert "slug" not in str(exc.value)

    def test_a_generic_object_beside_an_unscoped_one_asks_to_merge_them(self, catalog):
        """(manufacturer, name) is unique with nulls not distinct, so the Generic one cannot lose its manufacturer."""
        generic = {"id": 9, "name": "Generic", "slug": "generic"}
        cat, server = catalog(
            module_bay_types=[
                {"id": 8, "name": "QSFP-DD", "slug": "generic-qsfp-dd", "manufacturer": generic},
                {"id": 6, "name": "QSFP-DD", "slug": "qsfp-dd", "manufacturer": None},
            ],
            manufacturers=(*DEFAULT_MANUFACTURERS, generic),
        )
        with pytest.raises(ModuleBayTypeError) as exc:
            cat.ids_for("cisco", ["QSFP-DD"])
        message = str(exc.value)
        assert "id 6" in message
        assert "id 8" in message
        assert "delete id 8" in message
        assert "remove the manufacturer" not in message
        assert "slug" not in message
        assert not server.sent("POST", "module_bay_types")

    def test_the_merge_advice_names_the_slug_the_kept_bay_type_needs(self, catalog):
        generic = {"id": 9, "name": "Generic", "slug": "generic"}
        cat, _ = catalog(
            module_bay_types=[
                {"id": 8, "name": "QSFP-DD", "slug": "generic-qsfp-dd", "manufacturer": generic},
                {"id": 6, "name": "QSFP-DD", "slug": "legacy-qsfp-dd", "manufacturer": None},
            ],
            manufacturers=(*DEFAULT_MANUFACTURERS, generic),
        )
        with pytest.raises(ModuleBayTypeError, match="set the slug of id 6 to 'qsfp-dd'"):
            cat.ids_for("cisco", ["QSFP-DD"])

    def test_a_twin_migrated_between_the_lookups_is_not_reported(self, catalog, monkeypatch):
        """Both lookups then name the same record, and the advice would delete the only bay type left."""
        import copy

        generic = {"id": 9, "name": "Generic", "slug": "generic"}
        twin = {"id": 8, "name": "QSFP-DD", "slug": "qsfp-dd", "manufacturer": generic}
        cat, server = catalog(module_bay_types=[twin], manufacturers=(*DEFAULT_MANUFACTURERS, generic))
        real_matches = server.matches

        def matches(name, query):
            found = [copy.deepcopy(record) for record in real_matches(name, query)]
            if name == "module_bay_types" and query.get("manufacturer_id") == ["9"]:
                server.collection(name)[0]["manufacturer"] = None  # another operator migrates it now
            return found

        monkeypatch.setattr(server, "matches", matches)

        assert cat.ids_for("cisco", ["QSFP-DD"]) == [8]
        assert not server.sent("POST", "module_bay_types")

    def test_a_generic_file_and_an_unscoped_file_of_one_name_are_refused(self, tmp_path, catalog):
        write_module_bay_type(tmp_path, "Generic", "generic-sfp", "SFP")
        write_module_bay_type(tmp_path, None, "sfp", "SFP")
        cat, _ = catalog(root=tmp_path)
        with pytest.raises(ModuleBayCatalogError, match="Duplicate"):
            cat.identities_for("cisco", ["SFP"])

    @pytest.mark.parametrize("value", ["''", "", "7"], ids=["blank", "null", "number"])
    def test_a_present_but_malformed_manufacturer_is_refused(self, tmp_path, catalog, value):
        """Only an absent key means no manufacturer; a bare or blank one is a half-written entry."""
        directory = tmp_path / "module-bay-types" / "Generic"
        directory.mkdir(parents=True)
        (directory / "sfp.yaml").write_text(f"name: SFP\nslug: sfp\nmanufacturer: {value}\n", encoding="utf-8")
        cat, _ = catalog(root=tmp_path)
        with pytest.raises(ModuleBayCatalogError, match="manufacturer"):
            cat.identities_for("cisco", ["SFP"])


@pytest.mark.real_http
class TestRefusals:
    """An unresolved name and a conflicting identity are reported, never papered over."""

    def test_unresolved_name_raises_rather_than_dropping(self, catalog):
        cat, _ = catalog()
        with pytest.raises(ModuleBayTypeError) as exc:
            cat.ids_for("juniper", ["NO-SUCH-CLASS"])
        assert "NO-SUCH-CLASS" in str(exc.value)

    def test_same_name_different_slug_is_an_error_not_a_rename(self, catalog):
        """The catalog says mx304-re; NetBox holds mx304_re.  Never silently rename."""
        cat, server = catalog(
            module_bay_types=[{"id": 88, "name": "MX304-RE", "slug": "mx304_re", "manufacturer": {"id": 1}}]
        )
        with pytest.raises(ModuleBayTypeError) as exc:
            cat.ids_for("juniper", ["MX304-RE"])
        assert "mx304_re" in str(exc.value)
        assert "mx304-re" in str(exc.value)
        assert not server.sent("POST", "module_bay_types")

    @pytest.mark.parametrize("reply", ["lost", "truncated", "garbled"])
    def test_retries_exhausted_fail_the_definition_not_the_run(self, catalog, monkeypatch, reply):
        """The create commits but its reply breaks, and every lookup before a retry is dropped."""
        monkeypatch.setattr("core.retry.time.sleep", lambda _seconds: None)
        cat, server = catalog()
        server.broken_replies = {("POST", 1): reply, **{("GET", n): "lost" for n in (3, 4, 5)}}
        with pytest.raises(ModuleBayTypeError) as exc:
            cat.ids_for("juniper", ["MX304-RE"])
        assert "MX304-RE" in str(exc.value)
        assert len(server.sent("POST", "module_bay_types")) == 1
        assert len(cat.ids_for("juniper", ["MX304-LMIC"])) == 1


@pytest.mark.real_http
class TestRetries:
    """A dropped connection is retried, and a create whose reply broke is not repeated."""

    @pytest.fixture(autouse=True)
    def no_backoff(self, monkeypatch):
        """Skip the wait between attempts."""
        monkeypatch.setattr("core.retry.time.sleep", lambda _seconds: None)

    def test_a_dropped_lookup_is_retried(self, catalog):
        cat, server = catalog()
        server.broken_replies = {("GET", 1): "lost", ("GET", 2): "lost"}
        [bay_type_id] = cat.ids_for("juniper", ["MX304-RE"])
        assert [r["id"] for r in server.collection("module_bay_types")] == [bay_type_id]

    def test_a_competing_slug_is_not_recovered_after_a_dropped_create(self, catalog, monkeypatch):
        """Reject a competing record whose name matches but whose slug differs from the catalog."""
        cat, server = catalog()
        competing = {"id": 88, "name": "MX304-RE", "slug": "mx304_re", "manufacturer": {"id": 1}}
        server.broken_replies = {("POST", 1): "dropped"}
        real_write = server._write

        def write_with_competitor(handler, verb, name, payload, status, apply):
            """Insert the competing record after lookup and before the first create fails."""
            if verb == "POST" and name == "module_bay_types" and not server.collection(name):
                server.collection(name).append(competing)
            return real_write(handler, verb, name, payload, status, apply)

        monkeypatch.setattr(server, "_write", write_with_competitor)

        with pytest.raises(ModuleBayTypeError, match="NetBox rejected creating module bay type 'MX304-RE'"):
            cat.ids_for("juniper", ["MX304-RE"])

        assert server.collection("module_bay_types") == [competing]
        assert len(server.sent("POST", "module_bay_types")) == 2

    @pytest.mark.parametrize("reply", ["lost", "truncated", "garbled"])
    def test_a_module_bay_type_create_with_a_broken_reply_is_not_repeated(self, catalog, reply):
        cat, server = catalog()
        server.broken_replies = {("POST", 1): reply}
        [bay_type_id] = cat.ids_for("juniper", ["MX304-RE"])
        assert [r["id"] for r in server.collection("module_bay_types")] == [bay_type_id]
        assert len(server.sent("POST", "module_bay_types")) == 1

    @pytest.mark.parametrize("reply", ["lost", "truncated", "garbled"])
    def test_a_manufacturer_create_with_a_broken_reply_is_not_repeated(self, catalog, reply):
        cat, server = catalog(manufacturers=())
        server.broken_replies = {("POST", 1): reply}
        cat.ids_for("juniper", ["MX304-RE"])
        assert [r["slug"] for r in server.collection("manufacturers")] == ["juniper"]
        assert len(server.sent("POST", "manufacturers")) == 1
        assert len(server.collection("module_bay_types")) == 1


@pytest.mark.real_http
class TestCatalogReading:
    """The catalog is read from real files on disk, including the shapes that are rejected."""

    def test_a_symlinked_manufacturer_directory_wins_over_generic(self, tmp_path, catalog):
        """Resolve an entry from a linked manufacturer directory before the Generic fallback."""
        root = tmp_path / "symlink-library"
        linked = tmp_path / "linked"
        write_module_bay_type(linked, "Juniper", "juniper-qsfp-dd", "QSFP-DD")
        write_module_bay_type(root, "Generic", "qsfp-dd", "QSFP-DD")
        (root / "module-bay-types" / "Juniper").symlink_to(
            linked / "module-bay-types" / "Juniper", target_is_directory=True
        )
        cat, server = catalog(root=root)

        assert cat.identities_for("juniper", ["QSFP-DD"]) == frozenset({("juniper", "juniper-qsfp-dd")})
        assert len(cat.ids_for("juniper", ["QSFP-DD"])) == 1
        assert server.sent("POST", "module_bay_types") == [
            {"name": "QSFP-DD", "slug": "juniper-qsfp-dd", "manufacturer": 1}
        ]

    def test_entry_without_a_description_is_created_without_one(self, tmp_path, catalog):
        write_module_bay_type(tmp_path, "Generic", "sfp", "SFP")
        cat, server = catalog(root=tmp_path)
        cat.ids_for("generic", ["SFP"])
        created = server.sent("POST", "module_bay_types")
        assert created == [{"name": "SFP", "slug": "sfp", "manufacturer": None}]

    def test_non_yaml_files_and_empty_documents_are_skipped(self, tmp_path, catalog):
        write_module_bay_type(tmp_path, "Generic", "sfp", "SFP")
        (tmp_path / "module-bay-types" / "Generic" / "README.md").write_text("not a catalog entry\n")
        (tmp_path / "module-bay-types" / "Generic" / "blank.yaml").write_text("# only a comment\n")
        cat, _ = catalog(root=tmp_path)
        assert len(cat.ids_for("generic", ["SFP"])) == 1

    def test_a_yaml_document_that_is_not_a_mapping_is_refused(self, tmp_path, catalog):
        """Silently skipping it shrinks the catalog, and a Generic entry then answers instead."""
        write_module_bay_type(tmp_path, "Generic", "sfp", "SFP")
        directory = tmp_path / "module-bay-types" / "Juniper"
        directory.mkdir(parents=True, exist_ok=True)
        (directory / "sfp.yaml").write_text("- name: SFP\n  slug: sfp\n", encoding="utf-8")
        cat, _ = catalog(root=tmp_path)

        with pytest.raises(ModuleBayCatalogError):
            cat.identities_for("Juniper", ["SFP"])

    def test_an_entry_missing_a_required_field_is_refused_at_load(self, tmp_path, catalog):
        """A half-written entry must fail as a catalog error, not as a KeyError mid-run."""
        directory = tmp_path / "module-bay-types" / "Generic"
        directory.mkdir(parents=True, exist_ok=True)
        (directory / "sfp.yaml").write_text("name: SFP\nmanufacturer: Generic\n", encoding="utf-8")
        cat, _ = catalog(root=tmp_path)

        with pytest.raises(ModuleBayCatalogError) as exc:
            cat.identities_for("generic", ["SFP"])
        assert "slug" in str(exc.value)
        assert "sfp.yaml" in str(exc.value)

    def test_unparseable_yaml_is_refused_as_a_catalog_error(self, tmp_path, catalog):
        """A parser error escaping the boundary ends the run before it reports anything."""
        directory = tmp_path / "module-bay-types" / "Generic"
        directory.mkdir(parents=True, exist_ok=True)
        (directory / "sfp.yaml").write_text("name: [\n", encoding="utf-8")
        cat, _ = catalog(root=tmp_path)

        with pytest.raises(ModuleBayCatalogError) as exc:
            cat.identities_for("generic", ["SFP"])
        assert "sfp.yaml" in str(exc.value)

    @pytest.mark.parametrize("content", [b"name: \xff\n", b"name: 2026-13-45\n"], ids=["utf-8", "date"])
    def test_a_file_that_cannot_be_decoded_is_refused_as_a_catalog_error(self, tmp_path, catalog, content):
        """Neither failure is a YAMLError, so both used to escape every catalog handler."""
        directory = tmp_path / "module-bay-types" / "Generic"
        directory.mkdir(parents=True, exist_ok=True)
        (directory / "sfp.yaml").write_bytes(content)
        cat, _ = catalog(root=tmp_path)

        with pytest.raises(ModuleBayCatalogError, match=r"sfp\.yaml"):
            cat.identities_for("generic", ["SFP"])

    @pytest.mark.parametrize("value", ["2026-12-22", "7", "[a]"], ids=["date", "number", "list"])
    @pytest.mark.parametrize("field", ["description", "comments"])
    def test_a_text_field_that_is_not_text_is_refused_at_load(self, tmp_path, catalog, field, value):
        """A date cannot be sent as JSON, so it used to end the run with a TypeError."""
        directory = tmp_path / "module-bay-types" / "Generic"
        directory.mkdir(parents=True)
        (directory / "sfp.yaml").write_text(f"name: SFP\nslug: sfp\n{field}: {value}\n", encoding="utf-8")
        cat, server = catalog(root=tmp_path)

        with pytest.raises(ModuleBayCatalogError, match=rf"sfp\.yaml.*{field}"):
            cat.ids_for("generic", ["SFP"])
        assert not server.sent("POST", "module_bay_types")

    def test_a_broken_catalog_is_read_once_not_on_every_lookup(self, tmp_path, catalog, monkeypatch):
        """The load caches only on success, so a bad catalog re-read the directory every time."""
        import core.module_bay_types as module

        write_module_bay_type(tmp_path, "Generic", "sfp", "SFP")
        write_module_bay_type(tmp_path, "Generic", "sfp-again", "SFP")
        cat, _ = catalog(root=tmp_path)

        reads = []
        real_scandir = module.os.scandir
        monkeypatch.setattr(module.os, "scandir", lambda *a, **k: reads.append(1) or real_scandir(*a, **k))

        for _ in range(3):
            with pytest.raises(ModuleBayCatalogError):
                cat.identities_for("generic", ["SFP"])
        assert len(reads) == 1

    def test_duplicate_scoped_entry_is_refused(self, tmp_path, catalog):
        """Two files claiming the same (manufacturer, name) would make a reference ambiguous."""
        write_module_bay_type(tmp_path, "Generic", "sfp", "SFP")
        write_module_bay_type(tmp_path, "Generic", "sfp-again", "SFP")
        cat, _ = catalog(root=tmp_path)
        with pytest.raises(ModuleBayCatalogError) as exc:
            cat.ids_for("generic", ["SFP"])
        assert "Duplicate" in str(exc.value)
        assert "SFP" in str(exc.value)


@pytest.mark.real_http
class TestMalformedReferences:
    """A reference list that is not a list of names is refused, never read as empty."""

    def test_a_bare_key_is_refused_rather_than_clearing(self, catalog):
        """`module_bay_types:` with no value parses as None; treating it as [] would clear."""
        cat, server = catalog()
        with pytest.raises(ModuleBayTypeError) as exc:
            cat.ids_for("juniper", None)
        assert "list of names" in str(exc.value)
        assert not server.sent("POST", "module_bay_types")
        assert not server.sent("POST", "manufacturers")

    def test_a_non_string_entry_is_refused(self, catalog):
        cat, _ = catalog()
        with pytest.raises(ModuleBayTypeError):
            cat.ids_for("juniper", [{"name": "MX304-RE"}])
        with pytest.raises(ModuleBayTypeError):
            cat.ids_for("juniper", ["MX304-RE", 7])
        with pytest.raises(ModuleBayTypeError):
            cat.ids_for("juniper", ["  "])

    def test_an_empty_list_is_allowed_and_holds_no_classes(self, catalog):
        """`module_bay_types: []` is an explicit instruction, not a malformed value."""
        cat, server = catalog()
        assert cat.ids_for("juniper", []) == []
        assert not server.sent("POST", "module_bay_types")
        assert not server.sent("POST", "manufacturers")

    def test_duplicate_names_collapse(self, catalog):
        """The relationship is a set, so a repeated name must not produce a repeated id."""
        cat, _ = catalog()
        once = cat.ids_for("juniper", ["MX304-RE"])

        assert len(once) == 1
        assert cat.ids_for("juniper", ["MX304-RE", "MX304-RE"]) == once


@pytest.mark.real_http
class TestACatalogFailureIsNotAPerComponentSkip:
    """A broken catalog is terminal for the run, but every caller recovers per component."""

    @staticmethod
    def _broken_catalog(tmp_path, catalog):
        root = tmp_path / "broken"
        write_module_bay_type(root, "Juniper", "mx304-re", "MX304-RE", "fine")
        # A half-written entry: the readers index on name and dereference slug.
        (root / "module-bay-types" / "Juniper" / "bad.yaml").write_text(
            "name: 123\nslug: bad\nmanufacturer: Juniper\n", encoding="utf-8"
        )
        return catalog(root=root)[0]

    def test_a_malformed_entry_is_not_reported_as_a_relation_change(self, tmp_path, catalog):
        """_relation_change recovers from ModuleBayTypeError, so a load failure must not be one."""
        from types import SimpleNamespace

        from core.change_detector import _relation_change
        from core.module_bay_types import ModuleBayCatalogError

        broken = self._broken_catalog(tmp_path, catalog)
        netbox_comp = SimpleNamespace(name="RE0", module_bay_types=[])

        with pytest.raises(ModuleBayCatalogError):
            _relation_change(
                "module_bay_types",
                {"name": "RE0", "module_bay_types": ["MX304-RE"]},
                netbox_comp,
                catalog=broken,
                manufacturer="Juniper",
            )

    def test_the_catalog_failure_is_not_a_module_bay_type_error(self, tmp_path, catalog):
        """Sibling, not subclass: an `except ModuleBayTypeError` must not swallow it."""
        from core.module_bay_types import ModuleBayCatalogError

        broken = self._broken_catalog(tmp_path, catalog)

        with pytest.raises(ModuleBayCatalogError) as caught:
            broken.identities_for("Juniper", ["MX304-RE"])

        assert not isinstance(caught.value, ModuleBayTypeError), "per-name catches would swallow it"

    def test_an_unresolved_name_is_still_a_recoverable_module_bay_type_error(self, catalog):
        """The split must not promote a per-name miss into a run-ending failure."""
        resolver, _server = catalog()

        with pytest.raises(ModuleBayTypeError):
            resolver.identities_for("Juniper", ["NOT-IN-CATALOG"])


@pytest.mark.real_http
class TestUnreadableCatalogDirectory:
    """A directory the catalog cannot read must fail the load, not silently shrink the catalog."""

    def test_an_unreadable_vendor_directory_is_not_silently_skipped(self, tmp_path, catalog):
        """The owner-scoped entry would vanish and the name would resolve to Generic instead."""
        import os

        if not hasattr(os, "geteuid"):
            pytest.skip("no POSIX ownership, so the permission bits mean nothing here")
        if os.geteuid() == 0:
            pytest.skip("root ignores the permission bits this test relies on")

        root = tmp_path / "library"
        write_module_bay_type(root, "Juniper", "qsfp-dd", "QSFP-DD", "the owner-scoped entry")
        write_module_bay_type(root, "Generic", "qsfp-dd", "QSFP-DD", "the fallback entry")
        vendor_dir = root / "module-bay-types" / "Juniper"
        os.chmod(vendor_dir, 0o000)
        try:
            resolver, _server = catalog(root=root)

            with pytest.raises(ModuleBayCatalogError):
                resolver.identities_for("Juniper", ["QSFP-DD"])
        finally:
            os.chmod(vendor_dir, 0o700)


@pytest.mark.real_http
class TestTextFields:
    """The catalog's description and comments reach NetBox on create and, with --update, on change."""

    def test_comments_are_sent_on_create(self, tmp_path, catalog):
        write_module_bay_type(tmp_path, "Juniper", "xn-fan", "XN-FAN", "Fan slot", comments="Fits the 7520")
        cat, server = catalog(root=tmp_path)
        cat.ids_for("juniper", ["XN-FAN"])
        assert server.sent("POST", "module_bay_types") == [
            {
                "name": "XN-FAN",
                "slug": "xn-fan",
                "manufacturer": 1,
                "description": "Fan slot",
                "comments": "Fits the 7520",
            }
        ]

    def test_a_changed_description_and_comments_are_patched(self, tmp_path, catalog):
        write_module_bay_type(tmp_path, "Juniper", "xn-fan", "XN-FAN", "Fan slot", comments="Fits the 7520")
        cat, server = catalog(
            root=tmp_path,
            module_bay_types=[
                {
                    "id": 9,
                    "name": "XN-FAN",
                    "slug": "xn-fan",
                    "manufacturer": {"id": 1, "slug": "juniper"},
                    "description": "Old",
                    "comments": "",
                }
            ],
        )
        assert cat.update_existing({"juniper"}) == (1, [])
        assert server.sent("PATCH", "module_bay_types") == [
            {"id": 9, "description": "Fan slot", "comments": "Fits the 7520"}
        ]

    def test_an_unchanged_bay_type_is_not_patched(self, tmp_path, catalog):
        write_module_bay_type(tmp_path, "Juniper", "xn-fan", "XN-FAN", "Fan slot", comments="Fits the 7520")
        cat, server = catalog(
            root=tmp_path,
            module_bay_types=[
                {
                    "id": 9,
                    "name": "XN-FAN",
                    "slug": "xn-fan",
                    "manufacturer": {"id": 1, "slug": "juniper"},
                    "description": "Fan slot",
                    "comments": "Fits the 7520",
                }
            ],
        )
        assert cat.update_existing({"juniper"}) == (0, [])
        assert not server.sent("PATCH", "module_bay_types")

    def test_a_field_the_catalog_omits_is_not_cleared(self, tmp_path, catalog):
        write_module_bay_type(tmp_path, "Juniper", "xn-fan", "XN-FAN", "Fan slot")
        cat, server = catalog(
            root=tmp_path,
            module_bay_types=[
                {
                    "id": 9,
                    "name": "XN-FAN",
                    "slug": "xn-fan",
                    "manufacturer": {"id": 1, "slug": "juniper"},
                    "description": "Fan slot",
                    "comments": "Set in NetBox",
                }
            ],
        )
        assert cat.update_existing({"juniper"}) == (0, [])
        assert not server.sent("PATCH", "module_bay_types")

    def test_a_field_with_no_value_is_not_cleared(self, tmp_path, catalog):
        """A bare ``comments:`` key parses to null; NetBox refuses null for a text field."""
        write_module_bay_type(tmp_path, "Juniper", "xn-fan", "XN-FAN", "Fan slot")
        path = tmp_path / "module-bay-types" / "Juniper" / "xn-fan.yaml"
        path.write_text(path.read_text(encoding="utf-8") + "comments:\n", encoding="utf-8")
        cat, server = catalog(
            root=tmp_path,
            module_bay_types=[
                {
                    "id": 9,
                    "name": "XN-FAN",
                    "slug": "xn-fan",
                    "manufacturer": {"id": 1, "slug": "juniper"},
                    "description": "Old",
                    "comments": "Set in NetBox",
                }
            ],
        )
        assert cat.update_existing({"juniper"}) == (1, [])
        assert server.sent("PATCH", "module_bay_types") == [{"id": 9, "description": "Fan slot"}]

    def test_only_selected_vendors_and_unscoped_bay_types_are_updated(self, tmp_path, catalog):
        write_module_bay_type(tmp_path, "Juniper", "xn-fan", "XN-FAN", "New Juniper text")
        write_module_bay_type(tmp_path, "Cisco", "c-fan", "C-FAN", "New Cisco text")
        write_module_bay_type(tmp_path, None, "sfp", "SFP", "New SFP text")
        cat, server = catalog(
            root=tmp_path,
            module_bay_types=[
                {
                    "id": 1,
                    "name": "XN-FAN",
                    "slug": "xn-fan",
                    "manufacturer": {"id": 1, "slug": "juniper"},
                    "description": "Old",
                },
                {
                    "id": 2,
                    "name": "C-FAN",
                    "slug": "c-fan",
                    "manufacturer": {"id": 2, "slug": "cisco"},
                    "description": "Old",
                },
                {"id": 3, "name": "SFP", "slug": "sfp", "manufacturer": None, "description": "Old"},
            ],
        )
        assert cat.update_existing({"juniper"}) == (2, [])
        patched = [entry["id"] for entry in server.sent("PATCH", "module_bay_types")]
        assert sorted(patched) == [1, 3]

    def test_a_bay_type_with_another_slug_is_left_for_resolution_to_report(self, tmp_path, catalog):
        write_module_bay_type(tmp_path, "Juniper", "xn-fan", "XN-FAN", "Fan slot")
        cat, server = catalog(
            root=tmp_path,
            module_bay_types=[
                {
                    "id": 9,
                    "name": "XN-FAN",
                    "slug": "other",
                    "manufacturer": {"id": 1, "slug": "juniper"},
                    "description": "Old",
                }
            ],
        )
        assert cat.update_existing({"juniper"}) == (0, [])
        assert not server.sent("PATCH", "module_bay_types")

    def test_a_bay_type_missing_from_netbox_is_not_created(self, tmp_path, catalog):
        write_module_bay_type(tmp_path, "Juniper", "xn-fan", "XN-FAN", "Fan slot")
        cat, server = catalog(root=tmp_path)
        assert cat.update_existing({"juniper"}) == (0, [])
        assert not server.sent("POST", "module_bay_types")

    def test_a_library_without_a_catalog_has_nothing_to_update(self, tmp_path, catalog):
        cat, server = catalog(root=tmp_path)
        assert cat.update_existing({"juniper"}) == (0, [])
        assert not server.sent("GET", "module_bay_types")

    @pytest.mark.parametrize("kind", ["file", "broken-link"])
    def test_a_catalog_path_that_is_not_a_directory_is_refused(self, tmp_path, catalog, kind):
        """Only an absent path means the library has no catalog."""
        path = tmp_path / "module-bay-types"
        if kind == "file":
            path.write_text("not a directory\n", encoding="utf-8")
        else:
            path.symlink_to(tmp_path / "missing")
        cat, _ = catalog(root=tmp_path)

        with pytest.raises(ModuleBayCatalogError, match="module-bay-types"):
            cat.update_existing({"juniper"})

    def test_a_catalog_path_that_cannot_be_checked_is_refused(self, tmp_path, catalog):
        """A checkout path below a regular file is an error, not a library without a catalog."""
        (tmp_path / "checkout").write_text("not a directory\n", encoding="utf-8")
        cat, _ = catalog(root=tmp_path / "checkout")

        with pytest.raises(ModuleBayCatalogError, match="module-bay-types"):
            cat.update_existing({"juniper"})

    def test_no_entry_in_scope_asks_netbox_nothing(self, tmp_path, catalog):
        write_module_bay_type(tmp_path, "Juniper", "xn-fan", "XN-FAN", "Fan slot")
        cat, server = catalog(root=tmp_path)
        assert cat.update_existing({"cisco"}) == (0, [])
        assert not server.sent("GET", "module_bay_types")

    def test_a_rejected_update_is_logged_and_the_rest_go_on(self, tmp_path, catalog):
        write_module_bay_type(tmp_path, "Juniper", "xn-fan", "XN-FAN", "Fan slot")
        write_module_bay_type(tmp_path, "Juniper", "xn-pwr", "XN-PWR", "Power slot")
        handle = Handle()
        cat, server = catalog(
            root=tmp_path,
            handle=handle,
            module_bay_types=[
                {
                    "id": 8,
                    "name": "XN-FAN",
                    "slug": "xn-fan",
                    "manufacturer": {"id": 1, "slug": "juniper"},
                    "description": "Old",
                },
                {
                    "id": 9,
                    "name": "XN-PWR",
                    "slug": "xn-pwr",
                    "manufacturer": {"id": 1, "slug": "juniper"},
                    "description": "Old",
                },
            ],
        )
        server.errors[("PATCH", "module_bay_types")] = 400
        updated, failed = cat.update_existing({"juniper"})
        assert updated == 0
        assert [identity for identity, _ in failed] == ["Juniper/XN-FAN", "Juniper/XN-PWR"]
        assert all("rejected" in reason for _, reason in failed)
        assert sorted(entry["id"] for entry in server.sent("PATCH", "module_bay_types")) == [8, 9]
        assert sum("rejected" in line for line in handle.lines) == 2
