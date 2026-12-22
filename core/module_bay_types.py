"""Resolve module-bay-type reference names to NetBox ids.

A device type's bay says which classes of module it accepts, and a module type says
which classes it belongs to.  Both sides name those classes as plain strings, so
something has to turn a name into the id of one specific NetBox object, creating it
when the target instance has never seen it.

That is this module.  Callers pass the owning manufacturer and the names; they get
ids back.  The scope rule, the catalog files, the lookup, the creation, and the cache
stay in here, so the four call sites (device-type create, module-type create, change
detection, export) do not each restate them.
"""

import os

import pynetbox
import requests
import yaml

from core.errors import YAML_READ_ERRORS, FatalError
from core.normalization import slugify, values_equal
from core.retry import call_with_retry, create_with_retry

# Directory in the devicetype-library holding the catalog, one directory per manufacturer.
CATALOG_DIRNAME = "module-bay-types"

# The library keeps industry-standard bay types under Generic; NetBox keeps them with no manufacturer.
GENERIC_MANUFACTURER = "Generic"

# Catalog fields the importer writes to NetBox as they are, on create and on --update.
TEXT_FIELDS = ("description", "comments")


def manufacturer_slug(name):
    """Slugify a manufacturer name the way the library loader does.

    ``core.repo`` reduces every YAML ``manufacturer`` to this slug, because upstream data
    disagrees on case (RuggedCOM vs RuggedCom).  The catalog keys on the same slug so both
    sides meet on one value.
    """
    return slugify(name or "")


def _scope(entry):
    """Return the manufacturer slug that scopes a catalog entry, or None when it has no manufacturer."""
    return None if entry["manufacturer"] is None else manufacturer_slug(entry["manufacturer"])


class ModuleBayTypeError(FatalError):
    """A reference could not be resolved to exactly one NetBox object.

    Raised per definition so the caller can log it and continue with the next one.
    Never raised for a difference this module could paper over: an unresolved name and
    a conflicting identity are both reported rather than guessed at.
    """


class ModuleBayCatalogError(FatalError):
    """The catalog itself could not be read, so no name in it can be trusted.

    A sibling of :class:`ModuleBayTypeError`, never a subclass: every caller recovers from
    that one per definition, which would turn a single unreadable catalog into one skipped
    component after another instead of ending the run once.
    """


class ModuleBayTypeCatalog:
    """Turn module-bay-type names into NetBox ids, creating what is missing.

    ``ids_for(manufacturer, names)`` resolves each name in the owning manufacturer's
    scope, then among bay types with no manufacturer, and raises :class:`ModuleBayTypeError`
    if neither has it.  A catalog entry under ``Generic`` counts as one with no manufacturer,
    because NetBox's own YAML import looks only in those two scopes.  Resolution creates the
    NetBox object, and the manufacturer that owns it, when they do not exist yet.  Returned
    order is not meaningful; callers compare as sets.

    Export does not use this class: it reads the names off the records NetBox returned,
    because an export run resolves nothing and so has no id-to-name mapping of its own.
    """

    def __init__(self, netbox, repo_path, handle):
        """Store the NetBox client, the library checkout to read the catalog from, and the log handle."""
        self._netbox = netbox
        self._catalog_dir = os.path.join(repo_path, CATALOG_DIRNAME)
        self._handle = handle
        self._entries = None
        self._load_error = None
        self._ids = {}
        self._failures = {}
        self._manufacturer_ids = {}

    def ids_for(self, manufacturer, names):
        """Return the NetBox id for each name, resolved against *manufacturer* then the unscoped entries.

        *manufacturer* is a manufacturer slug, as produced by :func:`manufacturer_slug`.
        An empty list is a valid instruction to hold no classes; anything that is not a
        list of non-empty strings is refused rather than read as empty, because reading a
        malformed value as empty would drop a restriction the author asked for.
        """
        self._validate(names)
        # Duplicates collapse: the relationship is a set.
        return sorted({self._id_for(manufacturer, name) for name in names})

    def identities_for(self, manufacturer, names):
        """Return the identity each name resolves to, without touching NetBox.

        The identity is ``(manufacturer slug or None, slug)``: the object a reference means, not
        the name it is written as.  Two manufacturers may both define a class called
        ``X``, so a name alone cannot say which object is intended.

        This is the query half of the module.  :meth:`ids_for` is the command half and
        creates what is missing; this one reads only the catalog files, so change
        detection can ask what a reference means without causing anything to exist.
        """
        self._validate(names)
        return frozenset(
            (_scope(entry), entry["slug"]) for entry in (self._lookup(manufacturer, name) for name in names)
        )

    @staticmethod
    def _validate(names):
        """Reject anything that is not a list of non-empty names."""
        if names is None or not isinstance(names, list):
            raise ModuleBayTypeError(f"module_bay_types must be a list of names, got {names!r}")
        for name in names:
            if not isinstance(name, str) or not name.strip():
                raise ModuleBayTypeError(f"module_bay_types entries must be non-empty names, got {name!r}")

    def _id_for(self, manufacturer, name):
        entry = self._lookup(manufacturer, name)
        cache_key = (_scope(entry), entry["name"])
        if cache_key in self._failures:
            raise self._failures[cache_key]
        if cache_key not in self._ids:
            self._ids[cache_key] = self._netbox_id(entry)
        return self._ids[cache_key]

    def _lookup(self, manufacturer, name):
        """Find the catalog entry for *name*, owner scope first, then the unscoped entries."""
        entries = self._load_catalog()
        for scope in (manufacturer, None):
            entry = entries.get((scope, name))
            if entry is not None:
                return entry
        raise ModuleBayTypeError(
            f"Module bay type {name!r} is not in the catalog for manufacturer {manufacturer!r} or with no manufacturer"
        )

    def _load_catalog(self):
        """Read every catalog file once, indexed by (manufacturer, name).

        A failure is cached too: it is terminal for the run, and re-walking the tree for
        every later lookup only repeats the same error more slowly.
        """
        if self._entries is not None:
            return self._entries
        if self._load_error is not None:
            raise self._load_error
        try:
            self._entries = self._read_catalog()
        except ModuleBayCatalogError as exc:
            self._load_error = exc
            raise
        return self._entries

    def _read_catalog(self):
        """Read every catalog file and return its entries, indexed by (manufacturer, name)."""
        entries = {}
        for path in self._catalog_files():
            try:
                with open(path, encoding="utf-8") as handle:
                    data = yaml.safe_load(handle)
            except YAML_READ_ERRORS as exc:
                raise ModuleBayCatalogError(f"Module bay type catalog file {path!r} could not be read: {exc}") from exc
            if data is None:
                continue  # an empty or comment-only document is not an entry
            if not isinstance(data, dict):
                raise ModuleBayCatalogError(f"Module bay type in {path!r} is not a mapping, got {type(data).__name__}")
            # Reject a half-written entry here; the readers index on name and dereference slug.
            # An absent manufacturer means none; a present one must be a name.
            required = ("name", "slug", "manufacturer") if "manufacturer" in data else ("name", "slug")
            invalid = [field for field in required if not isinstance(data.get(field), str) or not data[field].strip()]
            invalid += [field for field in TEXT_FIELDS if not isinstance(data.get(field), str | None)]
            if invalid:
                raise ModuleBayCatalogError(
                    f"Module bay type in {path!r} is missing or malformed: {', '.join(invalid)}"
                )
            owner = data.get("manufacturer")
            if owner is not None and manufacturer_slug(owner) == manufacturer_slug(GENERIC_MANUFACTURER):
                owner = None
            entry = {**data, "manufacturer": owner}
            key = (_scope(entry), entry["name"])
            if key in entries:
                raise ModuleBayCatalogError(f"Duplicate module bay type {key[1]!r} for manufacturer {key[0]!r}")
            entries[key] = entry
        return entries

    def _catalog_files(self):
        """Return each YAML file in a folder of the catalog directory, the only place the library puts one."""
        try:
            with os.scandir(self._catalog_dir) as found:
                folders = sorted(entry.path for entry in found if entry.is_dir())
            return [
                os.path.join(folder, name)
                for folder in folders
                for name in sorted(os.listdir(folder))
                if name.endswith((".yaml", ".yml"))
            ]
        except OSError as exc:
            raise ModuleBayCatalogError(
                f"Module bay type catalog directory {exc.filename!r} could not be read: {exc}"
            ) from exc

    @staticmethod
    def _request(action, description, *args, **kwargs):
        """Call ``action(*args, **kwargs)``, a core.retry helper, and report a rejection as a catalog error.

        Callers resolve one definition at a time and recover from ModuleBayTypeError.  A
        raw RequestError or a dropped connection escapes that recovery and ends the run,
        which can leave a parent half created and every later definition unprocessed.
        """
        try:
            return action(*args, **kwargs)
        except pynetbox.RequestError as exc:
            raise ModuleBayTypeError(f"NetBox rejected {description}: {exc}") from exc
        except (requests.exceptions.RequestException, pynetbox.core.query.ContentError) as exc:
            raise ModuleBayTypeError(f"NetBox gave no usable reply for {description}: {exc}") from exc

    def _netbox_id(self, entry):
        """Return the id of the NetBox object for *entry*, creating it if absent."""
        if entry["manufacturer"] is None:
            manufacturer_id = None
            self._refuse_generic_twin(entry)
        else:
            manufacturer_id = self._manufacturer_id(entry["manufacturer"])
        # NetBox filters an empty reference with the value "null".
        scope = {"manufacturer_id": "null" if manufacturer_id is None else manufacturer_id}
        existing = self._request(
            call_with_retry,
            f"the lookup of module bay type {entry['name']!r}",
            lambda: list(self._netbox.dcim.module_bay_types.filter(name=entry["name"], **scope)),
        )
        for record in existing:
            if record.slug != entry["slug"]:
                raise ModuleBayTypeError(
                    f"NetBox already has module bay type {entry['name']!r} for "
                    f"{entry['manufacturer']!r} with slug {record.slug!r}, but the catalog "
                    f"says {entry['slug']!r}. Resolve the conflict in NetBox; this import "
                    f"will not rename it."
                )
            return record.id

        payload = {"name": entry["name"], "slug": entry["slug"], "manufacturer": manufacturer_id}
        payload.update({field: entry[field] for field in TEXT_FIELDS if entry.get(field)})
        created = self._request(
            create_with_retry,
            f"creating module bay type {entry['name']!r}",
            self._netbox.dcim.module_bay_types,
            payload,
            "slug",
            **scope,
        )
        self._handle.verbose_log(
            f"Module Bay Type Created: {entry['name']} ({entry['manufacturer'] or 'no manufacturer'}) - {created.id}"
        )
        return created.id

    def update_existing(self, manufacturer_slugs):
        """Write the catalog's text fields to the NetBox bay types that already exist.

        Returns how many changed and an ``(identity, reason)`` pair for each update NetBox rejected.

        Covers the entries of *manufacturer_slugs* and every entry with no manufacturer.  A bay
        type absent from NetBox stays absent: resolution creates it when a definition needs it.
        A record with another slug is left alone too, because resolution reports that conflict.
        """
        try:
            os.lstat(self._catalog_dir)
        except FileNotFoundError:
            return 0, []
        except OSError as exc:
            raise ModuleBayCatalogError(
                f"Module bay type catalog directory {self._catalog_dir!r} could not be read: {exc}"
            ) from exc
        entries = [
            entry
            for (scope, _name), entry in self._load_catalog().items()
            if scope is None or scope in manufacturer_slugs
        ]
        if not entries:
            return 0, []
        records = self._request(
            call_with_retry, "the lookup of module bay types", lambda: list(self._netbox.dcim.module_bay_types.all())
        )
        by_key = {
            (record.manufacturer.slug if record.manufacturer else None, record.name): record for record in records
        }
        updated = 0
        failed = []
        for entry in entries:
            record = by_key.get((_scope(entry), entry["name"]))
            if record is None or record.slug != entry["slug"]:
                continue
            changes = {
                field: entry[field]
                for field in TEXT_FIELDS
                if entry.get(field) is not None and not values_equal(entry[field], getattr(record, field, None))
            }
            if not changes:
                continue
            try:
                self._request(
                    call_with_retry,
                    f"the update of module bay type {entry['name']!r}",
                    self._netbox.dcim.module_bay_types.update,
                    [{"id": record.id, **changes}],
                )
            except ModuleBayTypeError as exc:
                self._handle.log(str(exc))
                failed.append((f"{entry['manufacturer'] or 'no manufacturer'}/{entry['name']}", str(exc)))
                continue
            self._handle.verbose_log(
                f"Module Bay Type Updated: {entry['name']} ({entry['manufacturer'] or 'no manufacturer'}) - "
                f"{record.id} (changed: {sorted(changes)})"
            )
            updated += 1
        return updated, failed

    def _refuse_generic_twin(self, entry):
        """Refuse *entry* when NetBox still holds it under the Generic manufacturer.

        A second object would take the template links while device bays and modules keep
        the Generic one, and NetBox then refuses module installs as incompatible.
        """
        # NetBox refuses a manufacturer slug filter for a slug that names no manufacturer.
        generic = self._request(
            call_with_retry,
            f"the lookup of manufacturer {GENERIC_MANUFACTURER!r}",
            lambda: list(self._netbox.dcim.manufacturers.filter(slug=manufacturer_slug(GENERIC_MANUFACTURER))),
        )
        if not generic:
            return
        twins = self._request(
            call_with_retry,
            f"the lookup of Generic module bay type {entry['name']!r}",
            lambda: list(self._netbox.dcim.module_bay_types.filter(manufacturer_id=generic[0].id, name=entry["name"])),
        )
        if not twins:
            return
        twin = twins[0]
        unscoped = self._request(
            call_with_retry,
            f"the lookup of module bay type {entry['name']!r}",
            lambda: list(self._netbox.dcim.module_bay_types.filter(manufacturer_id="null", name=entry["name"])),
        )
        if any(record.id == twin.id for record in unscoped):
            return  # someone removed its manufacturer between the two lookups
        if unscoped:
            kept = unscoped[0]
            # (manufacturer, name) is unique with nulls not distinct, so the twin cannot lose its manufacturer.
            slug_step = f", set the slug of id {kept.id} to {entry['slug']!r}" if kept.slug != entry["slug"] else ""
            message = (
                f"NetBox has module bay type {entry['name']!r} twice: id {kept.id} with no manufacturer "
                f"and id {twin.id} under manufacturer {GENERIC_MANUFACTURER!r}. In NetBox, move the module bays, "
                f"module bay templates and module types that use id {twin.id} to id {kept.id}, "
                f"delete id {twin.id}{slug_step}, then import again."
            )
        else:
            slug_step = f" and set its slug to {entry['slug']!r}" if twin.slug != entry["slug"] else ""
            message = (
                f"NetBox has module bay type {entry['name']!r} (id {twin.id}) under manufacturer "
                f"{GENERIC_MANUFACTURER!r}, but the library defines it with no manufacturer. In NetBox, "
                f"remove the manufacturer from that bay type{slug_step}, then import again."
            )
        self._handle.log(message)
        # The twin stays until someone migrates it, so report it once and refuse it after that.
        self._failures[(None, entry["name"])] = ModuleBayTypeError(message)
        raise self._failures[(None, entry["name"])]

    def _manufacturer_id(self, name):
        """Return the id of *name*, creating the manufacturer when the catalog needs it.

        A class one vendor defines can be filled by another vendor's module, so an import
        filtered to one manufacturer still has to create the manufacturer that owns the class.
        """
        if name in self._manufacturer_ids:
            return self._manufacturer_ids[name]
        found = self._request(
            call_with_retry,
            f"the lookup of manufacturer {name!r}",
            lambda: list(self._netbox.dcim.manufacturers.filter(slug=manufacturer_slug(name))),
        )
        if found:
            self._manufacturer_ids[name] = found[0].id
        else:
            created = self._request(
                create_with_retry,
                f"creating manufacturer {name!r}",
                self._netbox.dcim.manufacturers,
                {"name": name, "slug": manufacturer_slug(name)},
                "slug",
            )
            self._handle.verbose_log(f"Manufacturer Created: {name} - {created.id}")
            self._manufacturer_ids[name] = created.id
        return self._manufacturer_ids[name]
