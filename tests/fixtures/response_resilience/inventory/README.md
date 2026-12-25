# Offline inventory DTO corpus

All three files are **derived variant / implementation-derived synthetic**, authored
2026-12-25. They are not recorded API responses or vendor-validated examples.
Product release/build, capture timestamp and actual request provenance: **unknown /
not applicable**. No real response or credential was copied; names and identifiers
are fabricated. Unicode text deliberately exercises exact metadata preservation.
No external documentation was queried: these cases review existing local parser
contracts and introduce no product API usage.

| File | Existing implementation source | Intended DTO surface | Derivation |
| --- | --- | --- | --- |
| graylog-elements.json | redposture_core/inventory_adapters/graylog.py `_page_entries`, `_page_shape` | paginated stream/input metadata envelope | `elements`, visible row, page/per_page; global totals intentionally differ from visible rows |
| splunk-indexes.json | redposture_core/inventory_adapters/splunk.py `_index_total`, `_decode` | bounded index page | one entry with ACL-shaped content and paging; name fabricated |
| em-query.xml | redposture_core/inventory_adapters/veeam_enterprise_manager.py `_parse_xml`, `_count_from_query` | backup server reference query | prefixed namespace, Unicode name; test derives equivalent default namespace |

Local corroborating evidence is weaker than a raw capture:
`.redposture/qa/inventory-modules-20261130/splunk-live/wire-shape.json`
and `reader-wire.json` retain key names and paging only. Their sibling `report.md`
explicitly states response bodies and index names were not saved. It reports an
isolated `splunk/splunk:10.0.13` image with digest
`sha256:de327147989f447076db29358e1a103ea38546aea2308b4ad06b6d97dacb3758`
and count 13. The synthetic index fixture uses that count but is **not** a
reconstruction of an exact response from that release.

Output galleries under `.redposture/output-review/new-modules-20261201-format/`
are excluded as product evidence: inspected provenance declares `"mock": true`,
and the fixtures are rendered CLI objects. Tests exercise no remote transport,
login, service detection, configuration discovery, or secret extraction.

Raw-capture gap remains for VBR, Enterprise Manager, KSC, FleetDM, AWX, Zabbix,
NetBox, Splunk and Graylog. No release coverage is claimed by this corpus.
