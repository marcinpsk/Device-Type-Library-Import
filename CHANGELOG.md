# CHANGELOG

<!-- version list -->

## v1.13.0 (2026-12-24)


## v1.12.0 (2026-12-23)

### Bug Fixes

- **docker**: Rebuild images weekly and block fixable vulnerabilities (#184, [`22beeb0`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/22beeb02a14931ab5f2edc9e4a68da2aaf72523b))


### Chores

- **uv**: Use --system-certs instead of --native-tls (#181, [`2377233`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/23772332108c7a6a53d979ed217f027bd6173b95))
- **deps**: Bump the python-deps group with 2 updates (#182, [`07e7223`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/07e72236218c63a372770e231516f0e1b863e7ec))


### Features

- **module-bay-types**: Import comments and update text fields with --update (#180) (#183, [`be073c3`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/be073c3b4b7b6405241fd73b2adc9d5cb999cef4))
- **module-bay-types**: Import comments and update text fields with --update (#180, [`d301e2b`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/d301e2b55721147cc0960a6704278bd7a2a04d30))


### Testing

- **cli**: Run the cli with the test interpreter, not uv run (#179, [`bb5902d`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/bb5902d72d52ad5f3a9e711822e753836a31a2c3))



### Contributors

@dependabot[bot], @marcinpsk

## v1.11.0 (2026-12-18)

### Bug Fixes

- Module bay type vendor (#178, [`46e6524`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/46e65242cc99b37f565332fe65c8f796fa9c10f3))
- **repo**: Add repo_url=local sentinel to bypass git entirely (#178, [`46e6524`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/46e65242cc99b37f565332fe65c8f796fa9c10f3))
- **repo**: Validate the local library layout and share the check with export (#178, [`46e6524`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/46e65242cc99b37f565332fe65c8f796fa9c10f3))
- **repo**: Validate the local library layout and share the check with export (#178, [`46e6524`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/46e65242cc99b37f565332fe65c8f796fa9c10f3))
- **import**: Treat an absent type root as empty instead of crashing (#178, [`46e6524`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/46e65242cc99b37f565332fe65c8f796fa9c10f3))
- **export**: Default front-port positions for pre-4.5 servers (#178, [`46e6524`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/46e65242cc99b37f565332fe65c8f796fa9c10f3))
- **export**: Treat an omitted front-port positions as the default (#178, [`46e6524`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/46e65242cc99b37f565332fe65c8f796fa9c10f3))
- **config**: Report a netbox_url that sends the token in cleartext (#178, [`46e6524`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/46e65242cc99b37f565332fe65c8f796fa9c10f3))
- **module-bay-types**: Separate a catalog load failure from a name miss (#178, [`46e6524`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/46e65242cc99b37f565332fe65c8f796fa9c10f3))
- Close the paths that resolve a short catalog to the wrong entry (#178, [`46e6524`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/46e65242cc99b37f565332fe65c8f796fa9c10f3))
- Stop three silent data paths the adversarial review found (#178, [`46e6524`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/46e65242cc99b37f565332fe65c8f796fa9c10f3))
- **mappings**: Report legacy truncation and detect a legacy rear-port move (#178, [`46e6524`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/46e65242cc99b37f565332fe65c8f796fa9c10f3))
- **mappings**: Name the stanza as authoritative instead of blaming a conflict (#178, [`46e6524`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/46e65242cc99b37f565332fe65c8f796fa9c10f3))
- **mappings**: Only an explicit list may clear a relation (#178, [`46e6524`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/46e65242cc99b37f565332fe65c8f796fa9c10f3))
- **mappings**: Clearing a mapping now obeys --remove-components (#178, [`46e6524`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/46e65242cc99b37f565332fe65c8f796fa9c10f3))
- **import**: Normalize a naive started_at at construction (#178, [`46e6524`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/46e65242cc99b37f565332fe65c8f796fa9c10f3))
- **module-types**: Update the profile and attribute data of existing module types (#178, [`46e6524`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/46e65242cc99b37f565332fe65c8f796fa9c10f3))
- **module-types**: Drop the old profile's attributes when the profile changes (#178, [`46e6524`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/46e65242cc99b37f565332fe65c8f796fa9c10f3))
- **module-types**: Restore the old profile when a profile change fails (#178, [`46e6524`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/46e65242cc99b37f565332fe65c8f796fa9c10f3))
- **module-types**: Make the profile-change restore survive lost replies (#178, [`46e6524`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/46e65242cc99b37f565332fe65c8f796fa9c10f3))
- **module-types**: Restore the profile after any transport error (#178, [`46e6524`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/46e65242cc99b37f565332fe65c8f796fa9c10f3))
- **module-types**: Restore the profile after any failed profile change (#178, [`46e6524`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/46e65242cc99b37f565332fe65c8f796fa9c10f3))
- **module-types**: Keep declared empty attributes and restore after a failed clear (#178, [`46e6524`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/46e65242cc99b37f565332fe65c8f796fa9c10f3))
- **netbox**: Retry broken write replies without repeating a committed write (#178, [`46e6524`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/46e65242cc99b37f565332fe65c8f796fa9c10f3))
- **netbox**: Retry writes after a cut-off or non-json reply (#178, [`46e6524`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/46e65242cc99b37f565332fe65c8f796fa9c10f3))
- **netbox**: Look up a created object before retrying its write (#178, [`46e6524`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/46e65242cc99b37f565332fe65c8f796fa9c10f3))
- **images**: Retry image uploads and deletes through pynetbox (#178, [`46e6524`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/46e65242cc99b37f565332fe65c8f796fa9c10f3))
- **netbox**: Give each rest call a timeout (#178, [`46e6524`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/46e65242cc99b37f565332fe65c8f796fa9c10f3))
- **retry**: Look up a bulk create in chunks of 50 keys (#178, [`46e6524`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/46e65242cc99b37f565332fe65c8f796fa9c10f3))
- **repo**: Bind git to the library checkout on a pull (#178, [`46e6524`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/46e65242cc99b37f565332fe65c8f796fa9c10f3))
- **repo**: Ignore every inherited git location variable in open_repo (#178, [`46e6524`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/46e65242cc99b37f565332fe65c8f796fa9c10f3))
- **slugs**: Find definitions that the upstream index does not list (#178, [`46e6524`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/46e65242cc99b37f565332fe65c8f796fa9c10f3))
- **export**: Fill default port-mapping positions before the compare (#178, [`46e6524`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/46e65242cc99b37f565332fe65c8f796fa9c10f3))
- **export**: Compare relation-name lists without their order (#178, [`46e6524`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/46e65242cc99b37f565332fe65c8f796fa9c10f3))
- **images**: Do not take an old attachment as the retried upload (#178, [`46e6524`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/46e65242cc99b37f565332fe65c8f796fa9c10f3))
- **module-bay-types**: Keep the catalog identity on retry and symlinks (#178, [`46e6524`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/46e65242cc99b37f565332fe65c8f796fa9c10f3))
- **relations**: Treat an unscoped module bay type as its own identity (#178, [`46e6524`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/46e65242cc99b37f565332fe65c8f796fa9c10f3))
- **module-types**: Send an explicit attribute_data null as null on update (#178, [`46e6524`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/46e65242cc99b37f565332fe65c8f796fa9c10f3))
- **vendors**: Reduce vendor filters with the slug rule of discovery (#178, [`46e6524`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/46e65242cc99b37f565332fe65c8f796fa9c10f3))
- **module-bay-types**: Give a twin report that leads to a clean import (#178, [`46e6524`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/46e65242cc99b37f565332fe65c8f796fa9c10f3))
- **vendors**: Select a vendor's files by slug (#178, [`46e6524`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/46e65242cc99b37f565332fe65c8f796fa9c10f3))
- **module-bay-types**: Complete the twin merge advice (#178, [`46e6524`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/46e65242cc99b37f565332fe65c8f796fa9c10f3))
- **export**: Key library types by the importer's manufacturer slug (#178, [`46e6524`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/46e65242cc99b37f565332fe65c8f796fa9c10f3))
- **import**: Accept an exclusion when the library has no vendors (#178, [`46e6524`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/46e65242cc99b37f565332fe65c8f796fa9c10f3))


### Chores

- **lint**: Widen the ruff rule set and clear what it found (#178, [`46e6524`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/46e65242cc99b37f565332fe65c8f796fa9c10f3))
- **lint**: Widen the ruff rule set and clear what it found (#178, [`46e6524`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/46e65242cc99b37f565332fe65c8f796fa9c10f3))
- **lint**: Satisfy the widened rules for code added on develop (#178, [`46e6524`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/46e65242cc99b37f565332fe65c8f796fa9c10f3))
- **deps-dev**: Bump types-pyyaml (#177, [`ebc7eb1`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/ebc7eb17cfc685474e4d367ca6419481ae94b673))
- **deps**: Bump astral-sh/setup-uv (#176, [`3535bfd`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/3535bfdc8f4bba9c79164f95ed020df8892ebc45))
- **deps**: Bump amannn/action-semantic-pull-request (#172, [`3182b41`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/3182b415f6edc0bcba4cf033eaf9cae63a81939e))
- **deps**: Bump filelock from 4.2.1 to 4.3.0 (#171, [`32c0ee6`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/32c0ee621e0222102a3e13041375cff164bd1380))
- **deps**: Bump the python-deps group with 4 updates (#169, [`4db6efe`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/4db6efe9c4fa225457dd75d2424e8b8a149ce297))
- **deps**: Bump the github-actions group with 2 updates (#168, [`3f0b0e4`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/3f0b0e45e2f2169d0b3a1e830502391edca77de2))
- **deps-dev**: Bump the python-deps group with 2 updates (#167, [`9bc7143`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/9bc714331527e660631df51359cb29716bfb2a2c))
- **deps**: Bump python (#166, [`f0def1b`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/f0def1bffbb75aca16a00f0017442ce79007d967))
- **deps**: Bump the github-actions group with 2 updates (#164, [`fc546c7`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/fc546c7d1089a3ea9bffa0d542723f0bdbea735e))


### Code Style

- Apply the ruff autofix sweep (#178, [`46e6524`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/46e65242cc99b37f565332fe65c8f796fa9c10f3))


### Features

- **module-bay-types**: Carry netbox 4.7 module bay types through the importer (#178, [`46e6524`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/46e65242cc99b37f565332fe65c8f796fa9c10f3))
- **export**: Write the netbox 4.5 port-mappings stanza (#178, [`46e6524`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/46e65242cc99b37f565332fe65c8f796fa9c10f3))
- **export**: Report module bays exported without a position (#178, [`46e6524`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/46e65242cc99b37f565332fe65c8f796fa9c10f3))
- **import**: Add --exclude-vendors and exclude_vendors (#178, [`46e6524`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/46e65242cc99b37f565332fe65c8f796fa9c10f3))
- **module-bay-types**: Create generic bay types with no manufacturer (#178, [`46e6524`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/46e65242cc99b37f565332fe65c8f796fa9c10f3))


### Refactoring

- Drop version branches unreachable at the netbox 4.3 floor (#178, [`46e6524`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/46e65242cc99b37f565332fe65c8f796fa9c10f3))
- Remove two ways for the same fact to be stated twice (#178, [`46e6524`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/46e65242cc99b37f565332fe65c8f796fa9c10f3))
- **module-types**: Compare type relations through _relation_change (#178, [`46e6524`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/46e65242cc99b37f565332fe65c8f796fa9c10f3))
- **module-bay-types**: Read only the catalog folders, not the root (#178, [`46e6524`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/46e65242cc99b37f565332fe65c8f796fa9c10f3))


### Testing

- **module-bay-types**: Restore the vendor directory owner-only (#178, [`46e6524`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/46e65242cc99b37f565332fe65c8f796fa9c10f3))
- Split composite assertions and drop a useless lambda (#178, [`46e6524`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/46e65242cc99b37f565332fe65c8f796fa9c10f3))
- Keep fakenetbox ids unique and skip the write-retry backoff (#178, [`46e6524`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/46e65242cc99b37f565332fe65c8f796fa9c10f3))
- **component-cache**: Make the per-worker client test deterministic (#178, [`46e6524`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/46e65242cc99b37f565332fe65c8f796fa9c10f3))
- **vendors**: Cover file selection on the --slugs path (#178, [`46e6524`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/46e65242cc99b37f565332fe65c8f796fa9c10f3))



### Contributors

@dependabot[bot], @marcinpsk

## v1.10.0 (2026-11-17)

### Chores

- **deps-dev**: Bump the python-deps group with 2 updates (#165, [`e819cee`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/e819cee9914e620c0087e38bdb7289f252fc63a6))
- **deps-dev**: Bump the python-deps group with 4 updates (#163, [`84c5689`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/84c5689ec1b70b298a044017e93d932bf339ac59))
- **deps**: Bump astral-sh/setup-uv (#162, [`99ae29c`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/99ae29c6baf03893e97ac5ad48d2c7225d5dbb1d))
- **deps-dev**: Bump ruff (#161, [`90f761d`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/90f761d364a5036107280a3fef7c19a8f07838fb))
- **deps**: Bump the github-actions group across 1 directory with 3 updates (#159, [`0dce987`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/0dce9879e97e08b27cf3690b714cb51ed8ff23f2))
- **deps**: Bump filelock from 3.32.7 to 4.2.1 (#157, [`83b7f22`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/83b7f2265418d63f1ba75a1e3e8918fe84b7b25a))
- **deps**: Bump virtualenv from 21.14.9 to 21.14.13 (#158, [`ca610a1`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/ca610a1f7050c8980713ba2335e40b137fab5fe2))
- **deps-dev**: Bump the python-deps group with 3 updates (#156, [`746a01e`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/746a01e5114e8f54a89a086cfa99371710640109))


### Continuous Integration

- **test-netbox**: Pin the netbox python and update the version matrix (#160, [`3752e4e`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/3752e4e4ad5317998dbc1949fe095d24a68d28ba))


### Features

- Module bay types (#136, [`aea2066`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/aea20668abde73a8dde9344d4dddaece19b41947))



### Contributors

@dependabot[bot], @marcinpsk

## v1.9.1 (2026-10-23)

### Bug Fixes

- **deps**: Bump certifi from 2025.11.12 to 2026.10.19 (#153, [`782131d`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/782131d7742167b965dfccc0093f411f2eabc7f0))


### Chores

- **deps**: Bump virtualenv from 21.7.13 to 21.14.9 (#155, [`4b8ad90`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/4b8ad90df2a39a8cc7de4f89159dc979d6466a30))
- **deps**: Bump gitpython from 3.2.0 to 3.2.1 (#154, [`c571a8d`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/c571a8de690923dea52580d56dd5640d10bf1906))
- **deps**: Bump the python-deps group with 3 updates (#152, [`c2ac139`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/c2ac1390f7c0747a047b7b368c00b568d633e906))
- **deps**: Bump the github-actions group with 2 updates (#151, [`3056a39`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/3056a39e74109e66d7da14ad6d5eb6b11db9eca9))
- **deps**: Bump the python-deps group with 4 updates (#147, [`01d06bb`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/01d06bb14a03bd3af57c3b91cd2cdfc58b7cce0e))
- **deps**: Bump virtualenv from 20.36.1 to 21.7.13 (#146, [`74084ec`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/74084ec4e9cb9bfe587308ed4dff805eb281fefb))
- **deps**: Bump urllib3 from 2.7.0 to 2.8.0 (#145, [`cdcac30`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/cdcac308ca7488a4c2e242adfd32c9c7700da834))
- **deps-dev**: Bump the python-deps group with 2 updates (#144, [`004e36c`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/004e36c0a28ff60e0f69aad9dde31587bf21f073))
- **deps-dev**: Bump ruff in the python-deps group (#143, [`0e90d96`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/0e90d96002f5a2e1c09868e53b73036ee583a7a6))
- **deps**: Bump the github-actions group with 4 updates (#142, [`6b6ccc6`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/6b6ccc682ac634bfb1b7a731fedade4c77bf6d08))
- **deps-dev**: Bump the python-deps group with 2 updates (#141, [`fa83809`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/fa83809b87998e1b2e34df3cb2c1444421fddc20))
- **deps**: Bump astral-sh/setup-uv in the github-actions group (#140, [`e585915`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/e58591507b72f6e3c84c1b53fb1ec14446b78ce6))
- **deps**: Bump the python-deps group with 3 updates (#139, [`cefe0bd`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/cefe0bd3db0fc2b42bea6e4d26c62e45ea5471f1))
- **deps**: Bump docker/setup-qemu-action in the github-actions group (#138, [`47b4ddc`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/47b4ddcf9e48a2c19b7ad9d331e36d681be56160))
- **deps**: Bump the python-deps group with 3 updates (#131, [`93735be`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/93735be108b635b14927623716ef0f24ed74fc35))



### Contributors

@dependabot[bot]

## v1.9.0 (2026-09-03)

### Bug Fixes

- **netbox**: Name the item netbox rejected in a bulk create (#130, [`4e1556a`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/4e1556a28289cbd1c55c09a00d9694a7e886e774))
- **netbox**: Name the item netbox rejected in a bulk create (#130, [`4e1556a`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/4e1556a28289cbd1c55c09a00d9694a7e886e774))
- **report**: Count device-type creation failures in the run report (#130, [`4e1556a`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/4e1556a28289cbd1c55c09a00d9694a7e886e774))
- **report**: Record rack-type and module-type failures in the run report (#130, [`4e1556a`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/4e1556a28289cbd1c55c09a00d9694a7e886e774))
- **report**: Carry the component error into the device-type reason (#130, [`4e1556a`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/4e1556a28289cbd1c55c09a00d9694a7e886e774))
- **report**: Route component transport failures into the outcome reason (#130, [`4e1556a`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/4e1556a28289cbd1c55c09a00d9694a7e886e774))
- **report**: Route skipped-component reasons into the outcome reason (#130, [`4e1556a`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/4e1556a28289cbd1c55c09a00d9694a7e886e774))
- **report**: Scope component errors per entity and count partial device types (#130, [`4e1556a`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/4e1556a28289cbd1c55c09a00d9694a7e886e774))
- **report**: Stop calling create failures update failures (#130, [`4e1556a`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/4e1556a28289cbd1c55c09a00d9694a7e886e774))


### Features

- **report**: Name the vendor in each change-detection banner (#130, [`4e1556a`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/4e1556a28289cbd1c55c09a00d9694a7e886e774))


### Refactoring

- **report**: Derive run-summary failure counts from the outcome registry (#130, [`4e1556a`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/4e1556a28289cbd1c55c09a00d9694a7e886e774))



### Contributors

@marcinpsk

## v1.8.4 (2026-09-01)

### Bug Fixes

- **export**: Accept vendor tuples in the graphql manufacturer filter (#128, [`668a5c2`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/668a5c20c98d9807ad18aa574643d60d632ebe68))


### Chores

- **deps-dev**: Bump ruff in the python-deps group (#129, [`22898fc`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/22898fcb52b9c8fd4cd03617b07b5f145b875be1))



### Contributors

@dependabot[bot], @marcinpsk

## v1.8.3 (2026-08-25)

### Bug Fixes

- **repo**: Add repo_url=local sentinel to bypass git entirely (#127, [`c148384`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/c148384b06cc7a5d47b120fcf85eae270021b6e5))
- **repo**: Add repo_url=local sentinel to bypass git entirely (#127, [`c148384`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/c148384b06cc7a5d47b120fcf85eae270021b6e5))
- **repo**: Validate the local library layout and share the check with export (#127, [`c148384`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/c148384b06cc7a5d47b120fcf85eae270021b6e5))
- **repo**: Validate the local library layout and share the check with export (#127, [`c148384`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/c148384b06cc7a5d47b120fcf85eae270021b6e5))
- **import**: Treat an absent type root as empty instead of crashing (#127, [`c148384`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/c148384b06cc7a5d47b120fcf85eae270021b6e5))


### Chores

- **deps**: Bump the python-deps group with 2 updates (#125, [`823663a`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/823663a152eb2086fc6a15eb6a6672e054d3dd92))
- **deps**: Bump the github-actions group with 2 updates (#123, [`65248e7`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/65248e72eff57c80627b3b76f99b364c21c02560))


### Continuous Integration

- Run ci against older netbox (#122, [`4255da7`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/4255da7cbc2e3803e80796ded6899f5e6591e3bf))



### Contributors

@dependabot[bot], @marcinpsk

## v1.8.2 (2026-08-21)

### Bug Fixes

- **graphql**: Fall back to client-side vendor scoping when netbox rejects template filters (#121, [`7eab324`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/7eab3246f677be203aa2ad12b51eb87587f3b7f1))


### Chores

- **deps**: Bump the python-deps group with 2 updates (#119, [`88e7f6e`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/88e7f6e2ff6b9b7004a5d3b4e36ea7e1173fe017))
- **ci**: Rename pull request image build job (#118, [`53982ea`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/53982ea2a1bf8025aac46c23851c2e88dbdc1d2e))
- **ci**: Rename pull request image build job (#118, [`53982ea`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/53982ea2a1bf8025aac46c23851c2e88dbdc1d2e))



### Contributors

@dependabot[bot], @marcinpsk

## v1.8.1 (2026-08-13)

### Bug Fixes

- Apply graphql_page_size to the export graphql client (#117, [`2ac2407`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/2ac24070a1f41ce86610653e13982c98be6cee62))
- Address component cache review findings (#117, [`2ac2407`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/2ac24070a1f41ce86610653e13982c98be6cee62))
- Report the image and parse failures the run used to swallow (#117, [`2ac2407`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/2ac24070a1f41ce86610653e13982c98be6cee62))
- Report the image and parse failures the run used to swallow (#117, [`2ac2407`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/2ac24070a1f41ce86610653e13982c98be6cee62))
- Require image content type for image checks (#117, [`2ac2407`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/2ac24070a1f41ce86610653e13982c98be6cee62))
- Address pipeline review findings (#117, [`2ac2407`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/2ac24070a1f41ce86610653e13982c98be6cee62))
- Address consolidated review findings (#117, [`2ac2407`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/2ac24070a1f41ce86610653e13982c98be6cee62))


### Continuous Integration

- Gate pull requests into develop (#117, [`2ac2407`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/2ac24070a1f41ce86610653e13982c98be6cee62))
- Audit the workflows with zizmor, and slow dependabot down (#117, [`2ac2407`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/2ac24070a1f41ce86610653e13982c98be6cee62))


### Refactoring

- Importer with centralized configuration and import pipeline (#117, [`2ac2407`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/2ac24070a1f41ce86610653e13982c98be6cee62))
- Resolve a run's configuration once, into a value (#117, [`2ac2407`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/2ac24070a1f41ce86610653e13982c98be6cee62))
- Resolve a run's configuration once, into a value (#117, [`2ac2407`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/2ac24070a1f41ce86610653e13982c98be6cee62))
- Give the component cache one owner and a small interface (#117, [`2ac2407`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/2ac24070a1f41ce86610653e13982c98be6cee62))
- Give the component cache one owner and a small interface (#117, [`2ac2407`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/2ac24070a1f41ce86610653e13982c98be6cee62))
- Describe each component type once, in one registry (#117, [`2ac2407`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/2ac24070a1f41ce86610653e13982c98be6cee62))
- Give the pipeline an interface and the logger one job (#117, [`2ac2407`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/2ac24070a1f41ce86610653e13982c98be6cee62))
- Split loghandler into a sink and a fatal-error policy (#117, [`2ac2407`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/2ac24070a1f41ce86610653e13982c98be6cee62))
- Give the import pipeline an interface (#117, [`2ac2407`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/2ac24070a1f41ce86610653e13982c98be6cee62))
- Delete the interface members only tests use (#117, [`2ac2407`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/2ac24070a1f41ce86610653e13982c98be6cee62))


### Testing

- Load .env before integration collection, and resolve repo_path once (#117, [`2ac2407`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/2ac24070a1f41ce86610653e13982c98be6cee62))
- Make transport failures deterministic (#117, [`2ac2407`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/2ac24070a1f41ce86610653e13982c98be6cee62))
- Assert export config stop condition (#117, [`2ac2407`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/2ac24070a1f41ce86610653e13982c98be6cee62))



### Contributors

@marcinpsk

## v1.8.0 (2026-08-11)

### Bug Fixes

- Document docker usage and make a mounted repo volume work (#107, [`8318440`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/8318440265eedb9c0b9a92f423c25c915819af60))
- Document docker usage and make a mounted repo volume work (#107, [`8318440`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/8318440265eedb9c0b9a92f423c25c915819af60))
- Let export runs tolerate slugs from the environment (#107, [`8318440`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/8318440265eedb9c0b9a92f423c25c915819af60))
- Document digest pinning and cover the export slug clearing (#107, [`8318440`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/8318440265eedb9c0b9a92f423c25c915819af60))
- Present the bind-mount ownership modes as alternatives (#107, [`8318440`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/8318440265eedb9c0b9a92f423c25c915819af60))
- Stop the export comparing netbox against an absent library (#107, [`8318440`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/8318440265eedb9c0b9a92f423c25c915819af60))
- Treat a worktree or submodule checkout as an existing clone (#107, [`8318440`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/8318440265eedb9c0b9a92f423c25c915819af60))
- Name the two ways out in the absent-library error (#107, [`8318440`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/8318440265eedb9c0b9a92f423c25c915819af60))


### Continuous Integration

- Check the pr title parses as a conventional commit (#107, [`8318440`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/8318440265eedb9c0b9a92f423c25c915819af60))
- Let dependabot derive the commit scope (#107, [`8318440`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/8318440265eedb9c0b9a92f423c25c915819af60))


### Documentation

- Correct the host.docker.internal guidance for linux (#107, [`8318440`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/8318440265eedb9c0b9a92f423c25c915819af60))
- Document the export-diff arguments (#107, [`8318440`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/8318440265eedb9c0b9a92f423c25c915819af60))


### Features

- Add a container entrypoint so flags can be passed directly (#107, [`8318440`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/8318440265eedb9c0b9a92f423c25c915819af60))


### Refactoring

- Tidy the docker volume layer and the real-git test helper (#107, [`8318440`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/8318440265eedb9c0b9a92f423c25c915819af60))


### Testing

- Pin the git identity used by the real-git repo fixture (#107, [`8318440`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/8318440265eedb9c0b9a92f423c25c915819af60))
- Fail when the readme arguments table drifts from the parser (#107, [`8318440`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/8318440265eedb9c0b9a92f423c25c915819af60))
- Restore the lost def header that merged two tests (#107, [`8318440`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/8318440265eedb9c0b9a92f423c25c915819af60))
- Assert the exporter receives the parsed export options (#107, [`8318440`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/8318440265eedb9c0b9a92f423c25c915819af60))
- Make the docker smoke test detect a silently broken image (#107, [`8318440`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/8318440265eedb9c0b9a92f423c25c915819af60))
- Scan the files pytest collects, not a hand-written glob (#107, [`8318440`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/8318440265eedb9c0b9a92f423c25c915819af60))
- Harden the two new config guards (#107, [`8318440`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/8318440265eedb9c0b9a92f423c25c915819af60))



### Contributors

@marcinpsk

## v1.7.2 (2026-08-11)

### Bug Fixes

- Report the netbox response body on graphql http errors and retry 500 (#108, [`b098300`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/b098300f85d4b367d734f654395aea67095fdc12))


### Chores

- **deps**: Bump ruff from 0.16.1 to 0.16.2 in the python-deps group (#109, [`382c095`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/382c095f2197776f1ca4385db9fbde7c890c1f77))
- **deps**: Bump gitpython from 3.1.57 to 3.1.58 (#105, [`1953b53`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/1953b5334806a718856bd2a144e150baec7dd593))
- **deps**: Bump ruff from 0.16.0 to 0.16.1 in the python-deps group (#104, [`c2d2528`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/c2d2528ca5f6bb5e1abbcad744625e311c1a001f))



### Contributors

@dependabot[bot], @marcinpsk

## v1.7.1 (2026-08-03)

### Bug Fixes

- Include netbox status and response body in image upload errors (#103, [`3aa7bc3`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/3aa7bc3a3528e04e8bd44f60f77af366b22163b9))
- Include netbox status and response body in image upload errors (#103, [`3aa7bc3`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/3aa7bc3a3528e04e8bd44f60f77af366b22163b9))
- Escape control characters in logged netbox response bodies (#103, [`3aa7bc3`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/3aa7bc3a3528e04e8bd44f60f77af366b22163b9))


### Chores

- **ci**: Bump docker/login-action in the github-actions group (#101, [`b9a837e`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/b9a837e4d29104d431926e080df949a631337988))
- **deps**: Bump the python-deps group with 3 updates (#100, [`aea638f`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/aea638f93623d8501c0857b9ce4ef52bd927f128))
- **ci**: Bump the github-actions group with 4 updates (#99, [`f3acc46`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/f3acc46faeb16dcd7422d071dc8a1b3fe206b492))
- Add codeowners to auto-request @marcinpsk on prs ([`83d78da`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/83d78da8894b3f8ff49e54264152022be9c05607))
- **deps**: Bump the python-deps group with 2 updates (#98, [`35695f8`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/35695f825398039d72cad7f4f409568a8fc72da9))
- **deps**: Bump the python-deps group with 2 updates (#97, [`8b24715`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/8b247156a98d1fb85447bdd013f8461e1b65cc6c))
- **ci**: Bump astral-sh/setup-uv in the github-actions group (#96, [`7e5b2fb`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/7e5b2fb00d401b4c496e41a6fbea74759d4a20ad))
- **ci**: Bump the github-actions group with 6 updates (#95, [`39bd65e`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/39bd65e74f54befd71cabb2129ace134c606f8e5))
- **deps**: Bump ruff from 0.15.18 to 0.15.20 in the python-deps group (#94, [`b37ea64`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/b37ea64927ccd79d329af5b051f04b21dbe1db68))
- **ci**: Bump actions/setup-python in the github-actions group (#93, [`a6fe23b`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/a6fe23b8c40e216bd7e1be0fa1db72f899800946))
- **deps**: Bump the python-deps group with 3 updates (#92, [`55b5e9e`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/55b5e9eaba9e9e42fb55bc768e3628875158b8e8))
- **ci**: Bump actions/checkout in the github-actions group (#91, [`17b6a14`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/17b6a140789a26ec18c06e7f5611978236005061))
- **deps**: Bump the python-deps group with 2 updates (#89, [`64fd58d`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/64fd58d8df78c8c9fca71843e77df988d175bd3d))


### Continuous Integration

- Run weekly netbox-main test with login_required=true (#90, [`ef9e0e9`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/ef9e0e9375d30ad60f0785f936fe6630175165ac))
- Run integration tests via pytest instead of direct python invocation (#88, [`71bb410`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/71bb4106203f06da1e79b8132a9f549982ebb998))


### Testing

- Harden test suite — real objects over mocks, integration as pytest (#88, [`71bb410`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/71bb4106203f06da1e79b8132a9f549982ebb998))
- Register integration pytest mark (#88, [`71bb410`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/71bb4106203f06da1e79b8132a9f549982ebb998))
- Guard autouse fixtures against integration-marked tests (#88, [`71bb410`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/71bb4106203f06da1e79b8132a9f549982ebb998))
- Add integration conftest with collection-time skip guard (#88, [`71bb410`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/71bb4106203f06da1e79b8132a9f549982ebb998))
- Convert integration test to proper pytest module (#88, [`71bb410`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/71bb4106203f06da1e79b8132a9f549982ebb998))
- Replace magicmock data stubs with real objects across 4 test files (#88, [`71bb410`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/71bb4106203f06da1e79b8132a9f549982ebb998))
- Restore lost test, convert data-stub mocks to real objects (#88, [`71bb410`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/71bb4106203f06da1e79b8132a9f549982ebb998))



### Contributors

@dependabot[bot], @marcinpsk

## v1.7.0 (2026-06-10)

### Chores

- **deps**: Bump ruff from 0.15.15 to 0.15.16 in the python-deps group (#86, [`a266408`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/a266408194d1d20cfc796d5367d09bca1afbdcce))
- **ci**: Bump the github-actions group with 2 updates (#85, [`efb0103`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/efb010384afd9fe46dc3f3f681f74dd7b1e3b3e7))
- **deps**: Bump ruff from 0.15.14 to 0.15.15 in the python-deps group (#84, [`a615d5b`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/a615d5b9d2b291731c7f18b61d2b5e7aef2b2e83))


### Features

- Read dtl json slug indexes, keep pickle fallback (#87, [`5bece85`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/5bece857cad8460a2198d751be9a463e76be5a7b))



### Contributors

@dependabot[bot], @marcinpsk

## v1.6.2 (2026-06-03)

### Bug Fixes

- Integration idempotency suppressed banner (#83, [`95ec314`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/95ec314207c616a51c2ef7fe3615fc83559c8d2f))


### Chores

- **ci**: Bump docker/setup-qemu-action in the github-actions group (#82, [`5dc5aa9`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/5dc5aa9571ba50fdfde7fa228d4ce5acdf0b4d38))


### Continuous Integration

- Regenerate uv.lock on release and backfill to 1.6.1 (#83, [`95ec314`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/95ec314207c616a51c2ef7fe3615fc83559c8d2f))
- Enforce docstring coverage and enable branch coverage (#83, [`95ec314`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/95ec314207c616a51c2ef7fe3615fc83559c8d2f))


### Testing

- Assert idempotency via end-of-run summary, not suppressed banner (#83, [`95ec314`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/95ec314207c616a51c2ef7fe3615fc83559c8d2f))
- Anchor idempotency zero-count regexes; enforce docstring coverage (#83, [`95ec314`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/95ec314207c616a51c2ef7fe3615fc83559c8d2f))



### Contributors

@dependabot[bot], @marcinpsk

## v1.6.1 (2026-05-27)

### Bug Fixes

- Warn-and-skip on duplicate repo keys instead of crashing (#81, [`d3910c3`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/d3910c36a2f216fd87e8a111d7e51891dda61509))


### Chores

- **deps**: Bump ruff from 0.15.13 to 0.15.14 in the python-deps group (#80, [`1572c95`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/1572c95de706ac6d54a6b756172625f93d3a284d))



### Contributors

@dependabot[bot], @marcinpsk

## v1.6.0 (2026-05-25)

### Chores

- **ci**: Bump the github-actions group with 4 updates (#79, [`87e9ff7`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/87e9ff7235fcc72878b66ac4aef213cc3390cd33))
- **deps**: Bump the python-deps group with 2 updates (#72, [`d85e35d`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/d85e35d8ba729647c365bd79ccfbf7cdf4a88038))
- **deps**: Bump idna from 3.11 to 3.15 (#73, [`fcb7687`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/fcb76873cf86ee35838992fa2a42fac7a894f142))
- **deps**: Bump the python-deps group with 2 updates (#71, [`eee6356`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/eee6356f9af7aa9a774ef8d11bfe20d4bb63ee94))
- **deps**: Bump urllib3 from 2.6.3 to 2.7.0 (#70, [`4f2a785`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/4f2a78526607c3c656756aaa1aac4f1f471e0a7f))
- **deps**: Bump gitpython from 3.1.49 to 3.1.50 (#69, [`5f396b9`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/5f396b912e3a78a32d72735ad6e5d0b86eca0c84))
- **deps**: Bump gitpython in the python-deps group (#68, [`6722cca`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/6722ccaaed3fb107a524e8988df303801cecb22f))


### Features

- Per-vendor fetch, export-diff, verify-images, remove-unmanaged-types (#74, [`6fa0026`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/6fa0026cab3380b955e5631b5da41a0494d164ff))



### Contributors

@dependabot[bot], @marcinpsk

## v1.5.0 (2026-05-02)

### Bug Fixes

- Add schema-driven module type property detection and component comparison (#64, [`2af54a0`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/2af54a09255225f75457d159bbb6c5afbdf0f1e7))
- Update module type scalar properties (e.g. part_number) on --update (#64, [`2af54a0`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/2af54a09255225f75457d159bbb6c5afbdf0f1e7))
- Module change detection and diff-u report without --update (#64, [`2af54a0`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/2af54a09255225f75457d159bbb6c5afbdf0f1e7))
- Display none and empty string consistently in diff-u output (#64, [`2af54a0`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/2af54a09255225f75457d159bbb6c5afbdf0f1e7))
- Resolve all pre-commit issues (#64, [`2af54a0`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/2af54a09255225f75457d159bbb6c5afbdf0f1e7))
- Upload module-type images before scalar patch in existing-module path (#64, [`2af54a0`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/2af54a09255225f75457d159bbb6c5afbdf0f1e7))
- Three module change detection bugs (#64, [`2af54a0`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/2af54a09255225f75457d159bbb6c5afbdf0f1e7))
- Apply component changes for existing module types during --update (#64, [`2af54a0`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/2af54a09255225f75457d159bbb6c5afbdf0f1e7))
- Remove module_bay_templates from _no_module_type for idempotent caching (#64, [`2af54a0`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/2af54a09255225f75457d159bbb6c5afbdf0f1e7))
- Retry transient graphql connection errors and fix module type change report ordering (#64, [`2af54a0`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/2af54a09255225f75457d159bbb6c5afbdf0f1e7))
- Catch graphqlerror and netboxrequesterror with user-friendly messages (#64, [`2af54a0`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/2af54a09255225f75457d159bbb6c5afbdf0f1e7))
- Detect and skip duplicate (manufacturer, model) yaml definitions (#64, [`2af54a0`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/2af54a09255225f75457d159bbb6c5afbdf0f1e7))
- Apply --remove-components for module types and reject argparse abbreviations (#64, [`2af54a0`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/2af54a09255225f75457d159bbb6c5afbdf0f1e7))
- Address pr review findings and add coverage tests (#64, [`2af54a0`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/2af54a09255225f75457d159bbb6c5afbdf0f1e7))
- Address second-round coderabbit review findings (#64, [`2af54a0`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/2af54a09255225f75457d159bbb6c5afbdf0f1e7))
- Ruff format/c901 (#64, [`2af54a0`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/2af54a09255225f75457d159bbb6c5afbdf0f1e7))
- Defer module_type_properties loading; tighten mock shapes (#64, [`2af54a0`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/2af54a09255225f75457d159bbb6c5afbdf0f1e7))
- Address pr review round 9 findings (#64, [`2af54a0`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/2af54a09255225f75457d159bbb6c5afbdf0f1e7))
- Round-10 cr fixes: narrow except, preload guard, test hardening (#64, [`2af54a0`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/2af54a09255225f75457d159bbb6c5afbdf0f1e7))
- Re-raise preload errors instead of swallowing and caching empty records (#64, [`2af54a0`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/2af54a09255225f75457d159bbb6c5afbdf0f1e7))
- Defer module_updated accounting to post-component-reconciliation (#64, [`2af54a0`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/2af54a09255225f75457d159bbb6c5afbdf0f1e7))
- Count scalar success when component removals skipped + update docs (#64, [`2af54a0`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/2af54a09255225f75457d159bbb6c5afbdf0f1e7))
- Treat all-failed component api calls as a failure, not cached (#64, [`2af54a0`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/2af54a09255225f75457d159bbb6c5afbdf0f1e7))
- Distinguish partial from full component reconciliation via delta/count (#64, [`2af54a0`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/2af54a09255225f75457d159bbb6c5afbdf0f1e7))
- Exclusive module outcome counters, partial rendering, resolver sentinel + doc (#64, [`2af54a0`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/2af54a09255225f75457d159bbb6c5afbdf0f1e7))
- **schema_reader**: Use explicit allowlist for scalar property detection (#64, [`2af54a0`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/2af54a09255225f75457d159bbb6c5afbdf0f1e7))
- Accurate applied counts in log, module failure outcomes, and test hardening (#64, [`2af54a0`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/2af54a09255225f75457d159bbb6c5afbdf0f1e7))
- Correct module outcome reason and harden test assertions (#64, [`2af54a0`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/2af54a09255225f75457d159bbb6c5afbdf0f1e7))


### Chores

- Ruff format (#64, [`2af54a0`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/2af54a09255225f75457d159bbb6c5afbdf0f1e7))
- **deps**: Bump the python-deps group with 2 updates (#63, [`db057ab`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/db057abb807d487cbddcd88a679a5d2c3722a63d))
- **deps**: Bump gitpython from 3.1.46 to 3.1.47 (#62, [`2341906`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/23419063f9a2b65698444b4ed6987863de3d5fa0))


### Documentation

- Round-11 cr fixes — update docstrings for 3-tuple return and per-page callback (#64, [`2af54a0`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/2af54a09255225f75457d159bbb6c5afbdf0f1e7))


### Features

- Schema-driven property comparison for device/module types (#64, [`2af54a0`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/2af54a09255225f75457d159bbb6c5afbdf0f1e7))
- Full component comparison for module types with description/color/rf_role coverage (#64, [`2af54a0`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/2af54a09255225f75457d159bbb6c5afbdf0f1e7))
- Validate graphql component fetch counts against rest api (#64, [`2af54a0`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/2af54a09255225f75457d159bbb6c5afbdf0f1e7))
- Graphql count mismatch retry logic, 100% docstring coverage (#64, [`2af54a0`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/2af54a09255225f75457d159bbb6c5afbdf0f1e7))


### Refactoring

- Extract shared diff-u formatter into core/formatting.py (#64, [`2af54a0`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/2af54a09255225f75457d159bbb6c5afbdf0f1e7))
- Reuse changedetector instance via lazy cached property (#64, [`2af54a0`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/2af54a09255225f75457d159bbb6c5afbdf0f1e7))
- Remove power-port singular alias entirely (closes #67) (#64, [`2af54a0`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/2af54a09255225f75457d159bbb6c5afbdf0f1e7))


### Testing

- Tighten pending-removal and rack-type summary assertions (#64, [`2af54a0`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/2af54a09255225f75457d159bbb6c5afbdf0f1e7))



### Contributors

@dependabot[bot], @marcinpsk

## v1.4.0 (2026-04-23)

### Bug Fixes

- Centralize _unknown_src sentinel and fix coercion typeerror test (#61, [`0d74d42`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/0d74d429efece9ef9bbb7828a6b24ace88e6348d))


### Chores

- **ci**: Bump astral-sh/setup-uv in the github-actions group (#59, [`5a340e3`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/5a340e389ba8fdc2c4b19605fd87efc2f84c28ab))
- **deps**: Bump ruff from 0.15.10 to 0.15.11 in the python-deps group (#60, [`a761779`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/a76177932516f2ab505443fb0f8544dc6e3c0546))
- Document --slugs argument (#58, [`633c354`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/633c3540d4b913ae101aa66e15a19445261cf9c4))
- Small fixes (#58, [`633c354`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/633c3540d4b913ae101aa66e15a19445261cf9c4))
- Add info about v1 vs v2 tokens in readme (#57, [`126e445`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/126e445c97d6004937407410ca87ad04b908a388))
- **deps**: Bump the python-deps group with 3 updates (#53, [`85127a3`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/85127a39e8f7e8f7be29a4a206c2b9cf56cae6c3))


### Features

- Improve --verbose diff output for modified device types (#61, [`0d74d42`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/0d74d429efece9ef9bbb7828a6b24ace88e6348d))
- Improve --verbose diff output for modified device types (#61, [`0d74d42`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/0d74d429efece9ef9bbb7828a6b24ace88e6348d))


### Refactoring

- Extract shared normalize_values / values_equal helper (#61, [`0d74d42`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/0d74d429efece9ef9bbb7828a6b24ace88e6348d))



### Contributors

@dependabot[bot], @Frigyes06, @marcinpsk, Aaron Axvig

## v1.3.3 (2026-04-15)

### Bug Fixes

- Suppress insecurerequestwarning when ignore_ssl_errors is enabled (#56, [`46c4967`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/46c4967169cc85b5216b7ffd48c33ecda97ccf19))
- Use --native-tls instead of invalid --system-certs in pre-commit hooks (#56, [`46c4967`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/46c4967169cc85b5216b7ffd48c33ecda97ccf19))


### Chores

- **deps**: Bump pytest from 9.0.2 to 9.0.3 (#54, [`e977c4d`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/e977c4d252522357a2762bfcfa96e3e3c34c5c49))
- **ci**: Bump the github-actions group with 2 updates (#52, [`837d293`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/837d29310401c64c4e1ea2e39e639633b197b097))



### Contributors

@dependabot[bot], @marcinpsk

## v1.3.2 (2026-04-09)

### Bug Fixes

- Update module image discovery for flat upstream layout (#50, [`aaf1b3e`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/aaf1b3ea6ef92ed1a86ae5f77d147256e8bb27e6))


### Chores

- **deps**: Bump ruff from 0.15.8 to 0.15.9 in the python-deps group (#49, [`d5874c0`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/d5874c03db42143985d4b9c85271e89c0d015517))
- **ci**: Bump docker/login-action in the github-actions group (#48, [`2327192`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/2327192e31a4946853ec6aa128a48844c200536b))



### Contributors

@dependabot[bot], @marcinpsk

## v1.3.1 (2026-04-03)

### Bug Fixes

- Show actionable error for proxy/connection failures (#47, [`887db9c`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/887db9ca57c517e42333fe11c4929be659aa9c1f))
- Show actionable error message for proxy/connection failures (#47, [`887db9c`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/887db9ca57c517e42333fe11c4929be659aa9c1f))
- Catch graphql 403 and show actionable error message (#47, [`887db9c`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/887db9ca57c517e42333fe11c4929be659aa9c1f))
- Retry transient connection errors during bulk api operations (#47, [`887db9c`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/887db9ca57c517e42333fe11c4929be659aa9c1f))
- Catch graphqlerror from devicetypes initialization (#47, [`887db9c`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/887db9ca57c517e42333fe11c4929be659aa9c1f))


### Chores

- Use --native-tls for uv in pre-commit hooks (#47, [`887db9c`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/887db9ca57c517e42333fe11c4929be659aa9c1f))
- Standardize retry count in connection error log messages (#47, [`887db9c`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/887db9ca57c517e42333fe11c4929be659aa9c1f))
- **deps**: Bump the python-deps group with 2 updates (#45, [`79385ee`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/79385ee98f69369e31e76b28facee6293cae8319))



### Contributors

@dependabot[bot], @marcinpsk

## v1.3.0 (2026-03-31)

### Chores

- **deps**: Bump pygments from 2.19.2 to 2.20.0 (#44, [`67f1780`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/67f178027063851b9465d75ddd614747f25e8f2c))
- **ci**: Bump astral-sh/setup-uv in the github-actions group (#43, [`3c6c7a0`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/3c6c7a0b85ec20edcab59197200c86de2a334acb))
- **deps**: Bump requests from 2.32.5 to 2.33.0 (#42, [`11c1da0`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/11c1da0e67c6d6f3c3a6d1a71dd8554f83ac4a46))
- **deps**: Bump the python-deps group with 2 updates (#41, [`6ff350c`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/6ff350c6922ba2ee696fd11e82e226272626ad07))
- **ci**: Bump astral-sh/setup-uv in the github-actions group (#40, [`9b53248`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/9b53248084c205a9f872b3b157f87d15df2c0d66))
- **deps**: Bump ruff from 0.15.5 to 0.15.6 in the python-deps group (#39, [`04f116c`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/04f116c0db01481f21308d9d655c62b9f6e04a72))
- **ci**: Bump astral-sh/setup-uv in the github-actions group (#38, [`18d2aed`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/18d2aed0b3b87c3f17b6da2629393db41ce0380b))
- **ci**: Bump docker/setup-buildx-action in the github-actions group (#37, [`29fba71`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/29fba719c1b842beb93f63927dc9207c0c14067f))
- **ci**: Sha-pin all workflow actions and group dependabot updates ([`af0b4b1`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/af0b4b1aea572af65975e37d2d5180e45c9501b5))


### Features

- Resolve module type profile string to name dict for netbox api (#46, [`23603b2`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/23603b28f1a4dfb4a5f460a7d68d8f40d4a88164))
- Resolve module type profile string to name dict for netbox api (#46, [`23603b2`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/23603b28f1a4dfb4a5f460a7d68d8f40d4a88164))


### Testing

- Add edge-case tests for profile already-dict and null (#46, [`23603b2`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/23603b28f1a4dfb4a5f460a7d68d8f40d4a88164))



### Contributors

@dependabot[bot], @marcinpsk, Marcin Zieba

## v1.2.0 (2026-03-10)

### Bug Fixes

- Handle remote url mismatch and improve branch error message in pull_repo (#35, [`f5675bf`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/f5675bf071cdffaa6ab2234553e1cc8e0eba9c59))
- Address pr review comments - graphql 3-tier fallback, legacy mapping update, empty stanza, inline validation, multi-mapping test coverage, extract helper to reduce complexity (#35, [`f5675bf`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/f5675bf071cdffaa6ab2234553e1cc8e0eba9c59))
- Guard legacy 2-tuple _mappings unpack, validate rear-ports:[], simplenamespace in tests, assert call ordering (#35, [`f5675bf`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/f5675bf071cdffaa6ab2234553e1cc8e0eba9c59))
- Prune fetch, early-return port-mappings key, core.repo.glob patch, type= in no-change test (#35, [`f5675bf`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/f5675bf071cdffaa6ab2234553e1cc8e0eba9c59))
- Clear legacy rear_port on empty mappings; add devicetypes test factory (#35, [`f5675bf`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/f5675bf071cdffaa6ab2234553e1cc8e0eba9c59))
- Remove dead code in _build_mappings_patch (not m2m inside if m2m block) (#35, [`f5675bf`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/f5675bf071cdffaa6ab2234553e1cc8e0eba9c59))
- Thread yaml_data into legacy mapping path; add markdownlintignore for changelog (#35, [`f5675bf`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/f5675bf071cdffaa6ab2234553e1cc8e0eba9c59))


### Build System

- **deps**: Bump docker/metadata-action from 5 to 6 (#30, [`8447b2b`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/8447b2b1bb533f4e72fb9090df9a6ad97465b9c3))
- **deps**: Bump actions/upload-artifact from 4 to 7 (#31, [`947c5c9`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/947c5c925bbf97f63e3757acae537420d0a8464d))
- **deps**: Bump docker/login-action from 3 to 4 (#28, [`3621faa`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/3621faa24b7201ada353e9895f0ab2559e78507b))
- **deps**: Bump docker/build-push-action from 6 to 7 (#29, [`daa3cde`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/daa3cde32550a634d13b56c7f81bdca285b9cb97))
- **deps**: Bump python-dotenv from 1.2.1 to 1.2.2 (#33, [`0fef4b0`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/0fef4b06b64f986b6e614ecb6e1920eb93155e16))
- **deps-dev**: Bump ruff from 0.15.4 to 0.15.5 (#34, [`6632940`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/66329407c843453542c51e76d7fce279cd318115))
- **deps**: Bump docker/setup-qemu-action from 3 to 4 (#32, [`4ab06a8`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/4ab06a8c0cb15774f81c854ae3ec56b76ce3c855))


### Features

- Add full port-mappings stanza support with multi-mapping and change detection (#35, [`f5675bf`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/f5675bf071cdffaa6ab2234553e1cc8e0eba9c59))
- Add full port-mappings stanza support with multi-mapping and change detection (#35, [`f5675bf`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/f5675bf071cdffaa6ab2234553e1cc8e0eba9c59))


### Testing

- Add regression tests, version-path parametrize, and coverage gaps (#35, [`f5675bf`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/f5675bf071cdffaa6ab2234553e1cc8e0eba9c59))
- Assert no fallback retry when has_mappings guard fires in graphql fallback test (#35, [`f5675bf`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/f5675bf071cdffaa6ab2234553e1cc8e0eba9c59))



### Contributors

@dependabot[bot], @marcinpsk

## v1.1.0 (2026-03-01)

### Bug Fixes

- Address code review findings (src_file in error msg, empty env vars, slug guard, test assertions, docstrings, coverage xml) (#27, [`de988fc`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/de988fc76a6b8e19651686e308d31703130c4651))
- Coerce float strings via float() in _values_equal to avoid false updates (#27, [`de988fc`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/de988fc76a6b8e19651686e308d31703130c4651))
- Strip trailing newlines in _values_equal to handle yaml literal blocks (#27, [`de988fc`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/de988fc76a6b8e19651686e308d31703130c4651))
- Numeric coercion, missing exception key, deterministic glob, docs (#27, [`de988fc`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/de988fc76a6b8e19651686e308d31703130c4651))
- Address code review findings in log_handler and netbox_api (#27, [`de988fc`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/de988fc76a6b8e19651686e308d31703130c4651))


### Build System

- **deps**: Bump python from 3.12-slim to 3.14-slim (#26, [`ab23bcf`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/ab23bcf3cadd4950227da6d30c6041cba6863960))
- **deps-dev**: Bump ruff from 0.15.2 to 0.15.4 (#25, [`4946d44`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/4946d44013e55997881f38beb257c67610045520))


### Documentation

- Add contribution attribution to changelog and fix markdownlint (#27, [`de988fc`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/de988fc76a6b8e19651686e308d31703130c4651))


### Features

- Add rack-type, reduce complexity, add option to configure repo_path location (#27, [`de988fc`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/de988fc76a6b8e19651686e308d31703130c4651))
- Add ci coverage check, semantic-release contributor attribution (#27, [`de988fc`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/de988fc76a6b8e19651686e308d31703130c4651))
- Repo_path env var, move default back to project root, add path validation (#27, [`de988fc`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/de988fc76a6b8e19651686e308d31703130c4651))
- Add rack-types import support (netbox >= 4.1) (#27, [`de988fc`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/de988fc76a6b8e19651686e308d31703130c4651))


### Refactoring

- Reduce log_change_report complexity below 15 (#27, [`de988fc`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/de988fc76a6b8e19651686e308d31703130c4651))
- Reduce netbox_api.py complexity below 15 (#27, [`de988fc`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/de988fc76a6b8e19651686e308d31703130c4651))
- Reduce main() complexity below 15 (#27, [`de988fc`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/de988fc76a6b8e19651686e308d31703130c4651))


### Testing

- Achieve 100% coverage of nb-dt-import.py (#27, [`de988fc`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/de988fc76a6b8e19651686e308d31703130c4651))



### Contributors

@dependabot[bot], @marcinpsk

## v1.0.2 (2026-03-01)

### Bug Fixes

- Show proper image upload progress bar with total count (#24, [`a7c8d9b`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/a7c8d9b5021046432248e5e46309479dcaaaac4a))
- Show proper image upload progress bar with total count (#24, [`a7c8d9b`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/a7c8d9b5021046432248e5e46309479dcaaaac4a))
- Exclude already-uploaded images from progress bar total (#24, [`a7c8d9b`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/a7c8d9b5021046432248e5e46309479dcaaaac4a))


### Chores

- Updated dependencies (#24, [`a7c8d9b`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/a7c8d9b5021046432248e5e46309479dcaaaac4a))



### Contributors

@marcinpsk

## v1.0.1 (2026-02-28)

### Bug Fixes

- Use python directly instead of uv run in dockerfile cmd ([`3d8a808`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/3d8a8089cff8a0bde716864bbe5dc15ad9a0085d))



### Contributors

@Pa0x43

## v1.0.0 (2026-02-23)

### Bug Fixes

- Netbox 4.5+ compatibility with v2 token auth for ci improvements (#22, [`0ba1006`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/0ba1006344587ca0fb78effa0cbef03393aa386b))
- Weekly ci, core/ restructure, v2 token auth, and release workflow (#22, [`0ba1006`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/0ba1006344587ca0fb78effa0cbef03393aa386b))
- Update semantic-release config to v8+ and fix validate_git_url docstring (#22, [`0ba1006`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/0ba1006344587ca0fb78effa0cbef03393aa386b))
- Validate file:// urls have a non-empty path (#22, [`0ba1006`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/0ba1006344587ca0fb78effa0cbef03393aa386b))
- Correct netbox configuration path and heredoc indentation in ci (#21, [`3ff48ec`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/3ff48ec4bff5f9785991d9a1f58fd0efd01da9ff))
- Correct netbox configuration path and heredoc indentation in ci (#21, [`3ff48ec`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/3ff48ec4bff5f9785991d9a1f58fd0efd01da9ff))
- Restore checkov suppression comments and add explicit utf-8 encoding (#21, [`3ff48ec`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/3ff48ec4bff5f9785991d9a1f58fd0efd01da9ff))



### Contributors

@marcinpsk

## v0.4.0 (2026-02-22)

### Build System

- **deps-dev**: Bump ruff from 0.15.1 to 0.15.2 (#19, [`584011f`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/584011fa6e472ce5dde77bf00e47f62d04279cc5))
- **deps**: Bump rich from 14.3.2 to 14.3.3 (#20, [`e8366ca`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/e8366ca9d71f533f1f612e248f06c269f5a0ed1f))


### Features

- Migrate read queries from rest to graphql with configurable tuning (#18, [`7f63a0f`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/7f63a0f6b0bb65563b9a9a2c3aeefd46884a5f48))



### Contributors

@dependabot[bot], @marcinpsk

## v0.3.0 (2026-02-20)

### Bug Fixes

- 1. module-type progress tracking — wrapped files with get_progress_wrapper(progress, files, desc=parsing module types) before ([`0fde990`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/0fde990bb1f551261e00d9e0faf7d41b18ccd5c9))



### Contributors

@marcinpsk

## v0.2.0 (2026-02-17)

### Bug Fixes

- Skip absent yaml properties in change detection, remove unused method, fix update cache ([`17d3561`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/17d3561d36f7a5dded12698be6d3586317f1476a))
- Detect property removals, guard component removal detection, and fix null yaml values ([`641ff69`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/641ff6954d64c264dbdffde16193bc51172b8dac))
- Updated progress on compare ([`1f229f8`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/1f229f87f56ac053e16f5e59a955a0b41383be7c))
- Use _get_cached_or_fetch in _create_generic to fix module component detection ([`abb1c87`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/abb1c875be48ec3a66f0d74e3998887265d60b8c))
- Invalidate component cache after successful removal in remove_components ([`8a21f19`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/8a21f19308613fdd7217691b181b3f4ed8609fe2))
- Invalidate component cache after successful creation in _create_generic ([`50b7ba3`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/50b7ba3abb5de3e51fa55f8fe2fc70c83b451fff))
- Use item.name instead of str(item) for component cache keys ([`28c3eae`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/28c3eaec4edf7ce62eca6d8031f5b48e0def8a58))
- Use _get_cached_or_fetch in update/remove_components, fix endpoint.delete call ([`86a2e30`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/86a2e30cfe0cc8466a456116e778911eaccfe174))
- Respect empty cache in _get_cached_or_fetch, fix netbox capitalization ([`04d1510`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/04d1510a0590b7ce3ade016f23ddb9de1d8d84e7))
- Correct module counter keys, alias-aware component additions, per-item updates, readme typos ([`c981780`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/c98178078ff28793501f52a2f79ba3edea437a8d))
- Changed black to ruff format ([`3883d97`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/3883d979c84e492910c1cedef260118432f0dd99))
- Added --remove-components to remove components from models when yaml changed - for example conversion from interfaces to module-bays ([`69fc19a`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/69fc19a2735223f00918b586225ada45b588d4cf))
- Updated new device creation ([`07962a6`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/07962a660e3741bd622f66a00924559c802ec26e))
- Normalize trailing whitespace in change detection ([`498529b`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/498529b19f4576a9a5f2e40ffccf257d61a5b399))
- Handle pynetbox record objects in change detection ([`04a1592`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/04a1592cfa5a829db112becac3b320b6b699e27c))
- Image handling ([`681d4cb`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/681d4cb12258d815969496fb9af6456db37b5025))
- Image handling ([`287bfb1`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/287bfb1db2551a7d39d6805c0eef8fef1fbca1b9))
- Reformatted ([`0bf196c`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/0bf196cb8a18103a05bb657bebe7895389e4ba04))
- Defensive checks ([`db6dcb0`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/db6dcb0916ee5e07bd772e09845bf5f7108cbdea))
- Update logging ([`4d3cbf0`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/4d3cbf0ecee5972291a00db10cc7ab7240402ac9))
- Update url handling ([`9f80fdf`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/9f80fdf88519a540e4fbb86e54c74330ecfca6de))
- Image handling - closing files, simple url verification ([`92fea33`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/92fea33022635298afd7b8df564c323cfe70976e))
- Wording ([`965ad5c`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/965ad5cc6544440c1ec563e85f76fd590062a048))
- Remove old versions that dont work anymore ([`602f9d4`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/602f9d43895b0cb435f5b9eecdad792ac72ac159))
- Create poweroutlet with unambiguous powerport ([`16b922b`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/16b922b38388583be89ffa8cb0785aa02cdfc1a0))


### Build System

- **deps-dev**: Bump ruff from 0.14.9 to 0.15.1 ([`b8bc0fc`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/b8bc0fc02ce201a0fe5ef300e46202e69900773b))
- **deps**: Bump gitpython from 3.1.45 to 3.1.46 ([`b075e9d`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/b075e9df13caf936e39bbf377edc49679f59674a))
- **deps-dev**: Bump black from 25.12.0 to 26.1.0 ([`2885114`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/28851142c8dcb1a7acc24d184f6414dfb0b2f73d))
- **deps**: Bump pynetbox from 7.5.0 to 7.6.1 ([`016a4c2`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/016a4c2de1afca53c23de032a5aab4843dafaf9b))
- **deps-dev**: Bump pre-commit from 4.5.0 to 4.5.1 ([`f926447`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/f92644749f09efdb58c110386183237328c2e9f1))
- **deps**: Bump tqdm from 4.67.1 to 4.67.3 ([`0654d46`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/0654d46bae9cdfcc1f6714ccd556d2c7eeef663d))
- **deps**: Bump the uv group across 1 directory with 3 updates ([`8aa7283`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/8aa7283cd39ce8bea0dc01a9824d984c8d657a7a))
- **deps**: Bump actions/setup-python from 5 to 6 ([`7ea0b09`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/7ea0b090eb36a5333dda960294388ba42c6bbda7))
- **deps**: Bump astral-sh/setup-uv from 4 to 7 ([`3114e77`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/3114e77846e65cb325a41d230b90ec3d9424557e))
- **deps**: Bump actions/stale from 5 to 10 ([`e643eb2`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/e643eb275138720aff0d7f3824ad452413eaac55))
- **deps**: Bump actions/checkout from 4 to 6 ([`2a5618f`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/2a5618fe07a2c5d0514506724591456bf1496f33))
- **deps**: Bump urllib3 from 1.25.8 to 1.26.5 ([`3c12cb5`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/3c12cb5bb0d3b0eb8577233244e89df2e719bc60))
- **deps**: Bump pyyaml from 5.3 to 5.4 ([`4c1a412`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/4c1a412a44e57adee4ebb7cfef41d43423520ee4))


### Chores

- Added dependabot.yml, updated tests.yml and removed stale.yml ([`45fd416`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/45fd416f94d6079e1e8ec9a23eac7b50cc5bda05))
- Added .envrc ([`887585c`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/887585cc7dd228c5cb42066da6ef1e5f644f471b))
- Updated python deps ([`c6c422d`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/c6c422da3f8669f1cc45a6c8a0f4b1729eb88287))
- Updated python deps ([`d54e492`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/d54e492b83fd05a1a105b3a6b80eccdef4fa3e8c))
- Updated python deps ([`5a48621`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/5a48621bfd523035fe8760f9c12401335f656cd2))
- Formatting ([`da2859c`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/da2859c451f832e26a032ec7cd92bbb1ff627dab))
- Image lowercase ([`ce8dcb7`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/ce8dcb726764cf776fd16c4577ab7b99c4654dac))
- Update test ([`ce83e66`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/ce83e667b2d5b637eb1eca85e734c09c0866ef2c))
- Update test ([`e24b985`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/e24b985d1ac6cec7d1a214d278e599748550cc2e))
- Update test workflow - debug test hang ([`9c72fa4`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/9c72fa4aa0bf94a0f7260a306a61bc6bc2ccd5f3))
- Update test workflow - debug test hang ([`82a2f17`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/82a2f17152440c51e54a67a9b9dc1dbbca383ac2))
- Update ci workflow ([`176f31f`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/176f31f3b6c0ab7406fb0aa0e3afb2d0fbb0ee70))


### Features

- Add change detection and --update flag for device types ([`89994b1`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/89994b111a5137d9510ee0c29795327efc44cd28))
- Refactored part of it, added progress and caching to speed up updates ([`fafc0ab`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/fafc0abac0337245503246831f27f1862cac3810))


### Performance Improvements

- Scope component preload by vendor, global fetch when no vendors specified ([`c6d19d8`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/c6d19d834836e08653c396a915b3bf70a50498db))
- Scope component preload to relevant device types when vendors are filtered ([`45ddfe6`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/45ddfe6d3043bc32f68ea4cac97648b04e180d3c))


### Refactoring

- Consolidate change detection, dry up netbox_api, add markdownlint ([`aa21e48`](https://github.com/marcinpsk/Device-Type-Library-Import/commit/aa21e485b330feadd9b27db6059cc863d71f8dbf))



### Contributors

@dependabot[bot], Marcin Zieba, ndom91
