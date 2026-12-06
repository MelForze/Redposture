<p align="center">
  <a href="https://deepwiki.com/MelForze/Redposture"><img src="https://deepwiki.com/badge.svg" alt="Ask DeepWiki"></a>
  <a href="https://github.com/MelForze/Redposture/blob/main/LICENSE"><img src="https://img.shields.io/github/license/MelForze/Redposture?style=flat-square" alt="License"></a>
  <a href="https://github.com/MelForze/Redposture/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/MelForze/Redposture/ci.yml?branch=main&style=flat-square&label=CI" alt="CI"></a>
  <a href="https://pypi.org/project/redposture/"><img src="https://img.shields.io/pypi/v/redposture?style=flat-square" alt="PyPI version"></a>
  <img src="https://img.shields.io/badge/audit_modules-32-2b2f36?style=flat-square" alt="32 audit modules">
  <img src="https://img.shields.io/badge/Python-3.12%2B-2b2f36?style=flat-square" alt="Python 3.12+">
</p>

# RedPosture

CLI for authorized audits of exposed services. It identifies products, verifies access, reads available inventory, discovers secrets, and checks a bundled offline CVE catalog. Python 3.12+; 32 audit modules plus `scan`, `spray` and exporter workflows.

## Install

Install the latest **published** release from [PyPI](https://pypi.org/project/redposture/):

```bash
pipx install redposture
redposture --version
```

For the current repository code, use `python -m venv .venv`, `source .venv/bin/activate`, then `python -m pip install -e .`. A local version change appears on PyPI only after a release is published.

## Usage

### Service discovery

`scan` identifies services on supplied targets using the selected modules.
`-t` accepts the same URLs, host:port entries, bare hosts and target files as
`spray`. Use `--module` with a comma-separated selection or `all`.

```bash
redposture scan -t targets.txt --module postgres,kafka,redis,grafana --no-color
redposture scan -t targets.txt --module all -f json -o services.json
```

Explicit ports are preserved. Bare hosts use each module's existing default
port plan. The eight inventory API modules, VMware and Wazuh are also selectable.
Each check uses anonymous product identification. Authenticated-only or
ambiguous API responses remain `unverified`; a version is reported when the
detector confirms it. TXT shows confirmed services. `--debug` also shows
unverified and negative probes with available diagnostic details. JSON retains
all check results. `unavailable` means the probe could not reach or complete its
transport (for example refusal, timeout, DNS failure or a blocked proxy), rather
than a negative product match. API access gates and insufficient fingerprints
remain `unverified`; a completed foreign fingerprint can be `not_detected`.
JSON/debug retain concrete causes and bounded per-request diagnostics where
available; the summary counts `unverified` and `unavailable` separately. Input duplicates and proven backend aliases are
deduplicated. Existing output files are protected, and interrupted JSON reports
retain completed results with `complete: false`. Multiple selected modules share a bounded queue
with rotating target windows, so a slow module does not hold up the entire next
module. In this shared queue, only one logical probe at a time runs against an
exact host:port.
When a detector finds a UI or backend with a supported complementary surface,
scan also checks that surface. Both confirmed services can be shown; progress
counts the original target/port/module check once, after its follow-up finishes.
JSON tags follow-up rows with `check_kind: "complementary"` and counts their
unverified and unavailable outcomes separately.
For at least 32 checks per module, supported detectors use the common native async
runtime and its fixed concurrency/FD limits. Completed native results do not
wait for synchronous fallback workers. `-w` bounds those workers; modules
without native detection and smaller plans use the synchronous path.
Explicit proxies and proxychains4 keep synchronous network probes within the
shared queue; pending per-origin admission does not occupy a worker.
`--debug` shows the selected mode and fallback reason.
For additional API modules, a bare host:port tries HTTP and HTTPS on that same
port; an explicit URL pins the scheme. `--module-config` also accepts their
transport settings, for example `{"zabbix":{"tls":true,"ca_file":"qa-ca.pem"}}`.
Like staged detection, private/self-signed certificates are accepted by default;
`secure: true` or an explicit CA enables certificate validation.
TXT runs show a terminal progress bar and ETA for target/port/module checks.
The bar stays out of saved reports and JSON, and Ctrl+C retains the actual
completion percentage. Set `REDPOSTURE_NO_PROGRESS=1` to disable it.

Use `redposture vmware -t https://esxi.example --defcreds --enum-cve` to audit server VMware ESXi/ESX or vCenter. Use `-u root -p password` instead of `--defcreds` for a supplied pair. Acceptance requires a verified SOAP Login/currentSession, followed by logout; built-in pairs use independent sessions. `--enum-cve` combines the shared catalog and selected official version/build rules, including versions of visible vCenter hosts. VMware `--discover` and nonserver live selectors are removed from the public CLI. TLS/proxy and TXT/JSON are supported; legacy saved-inventory import remains available.

### Read-only inventory

`zabbix`, `veeam`, `ksc`, `awx`, `splunk`, `graylog`, `netbox` and `fleetdm`
inspect one explicitly selected product API endpoint. Reports separate product
identity, version, credential acceptance, permissions and the counts visible to the
caller. Use the API port and any reverse-proxy base path for your installation.

```bash
redposture netbox -t https://netbox.example --token-file ./netbox-readonly.token --enum-cve -f json
redposture zabbix -t https://zabbix.example -u Admin -p zabbix --show-inventory --discover
redposture splunk -t https://splunk.example:8000 --surface web -u auditor -p password --show-inventory
redposture veeam -t https://veeam.example:9398 --surface enterprise-manager -u auditor -p password --show-inventory
redposture ksc -t https://ksc.example:13299 -u auditor -p password --discover --show-inventory
```

`--token-file` accepts one pre-issued API credential and requires HTTPS.
`--tls-ca` adds trust for a deployment CA, and `--proxy` sets the transport proxy.
These modules also accept `-u`/`-p` or `--defcreds`, with a separate
session and result for each pair. The three credential modes are mutually
exclusive. `--defcreds` includes weak candidates; it does not imply that a product
ships with a fixed default password. Credentials require HTTPS. KSC accepts an
issued session ID or creates and verifies a temporary session for each pair.
KSC defaults to internal accounts; select `--account-type windows` and optionally
`--domain DOMAIN` for Windows credentials. KSC requests cleanup for the sessions
and read cursors it creates and reports unconfirmed cleanup; a pre-issued session
is never logged out by the command.

`--show-inventory` lists visible IDs, names and types. `--discover` scans readable
service objects with the shared disk-backed secret engine and a 900-second default
deadline (`--discover-time`). A denied, malformed, repeated or unfinished page
keeps earlier results and marks coverage incomplete. Server-masked values remain
unrecoverable. The current source coverage is:

| Module | Selected API objects |
|---|---|
| Zabbix | Hosts, templates and host groups; exposed host/template macro values |
| Veeam VBR | Repositories and backups through REST revision `1.3-rev2` |
| Veeam Enterprise Manager | Visible backup-server references through the versioned XML API |
| KSC | Policy sections from all visible groups and full task settings; no policy/task changes |
| AWX | Organizations, projects, inventories and job templates |
| Splunk | Index definitions through the selected management or Web listener |
| Graylog | Streams, inputs and pipeline definitions |
| NetBox | Full devices, prefixes and virtual machines, including custom fields, config context and comments |
| FleetDM | Hosts, visible teams, global policies and Fleet configuration |

Splunk Web uses its same-origin proxy and does not forward credentials to a guessed
management port. Its tested logout route did not revoke the Web session; reports
retain `session_cleanup:unconfirmed`. NetBox supports v1/v2 tokens and its Web
session login, reporting the product release separately from the API version.
A catalog result of `unsupported` with reason `no_entries_for_product` means
the offline catalog has no entries for that product.

Run `redposture MODULE -t TARGET`; `TARGET` can be a host, `host:port`, URL, CIDR/range, comma-separated list, or file. Use `redposture MODULE -h` for flags. `-o FILE` saves output; `-f json` selects JSON instead of TXT. `--debug` shows diagnostics. TXT contains confirmed services; unconfirmed detections remain in debug/JSON. Saved files contain no ANSI colors. `-ot, --out-target` removes matching hosts before ports are expanded; for example, `--out-target exclusions.txt`.

Repeated targets are removed while retaining their first occurrence. URL fragments and equivalent root URLs do not create extra jobs. Confirmed aliases of the same product and endpoint share one authentication/action pipeline; different ports, transports, service mounts and meaningful queries remain separate.

All 32 network audit modules, their UI probes, `spray` discovery and exporters `collect/trigger` support native async detection for batches of at least 32 endpoints. Authentication, inventory, discovery and execution keep synchronous workers and the same checks. Exporters collect continuously without waiting for a whole batch to finish.

| Endpoints after port expansion | Async detection limit |
| --- | ---: |
| 32–999 | 256 |
| 1,000–9,999 | 512 |
| 10,000+ | 1,024 |

The limit is selected once at startup, respecting the target count, available file descriptors and any explicit inflight cap. It does not change in response to CPU load, memory growth or event-loop delays. `--workers` controls synchronous work; smaller lists, hostnames, active proxies and unsupported responses use the original client. The higher limits are scheduling limits, not a claim that a million hosts have been tested.

For supported endpoints exposing both a backend and a UI, the second surface is an independent asynchronous task within the same bounded detection budget. A slow UI does not delay authentication or data reads for an already confirmed backend. Unsupported native checks retain their synchronous fallback. Retry pauses after sockets close can yield their detection slot to another target; waiting retries stay inside the bounded inflight window and keep their attempt counts and minimum intervals. Open or retained sockets continue to occupy a detection slot.

Detection distinguishes protocol compatibility from an identified product. `PostgreSQL-compatible endpoint` confirms PostgreSQL wire evidence, not an HTTP UI or a specific PostgreSQL/PgBouncer implementation. A startup rejection before an authentication challenge can leave `auth required:unknown`; it does not reject an untested password. UI fingerprints require product-specific evidence from complete responses. Kafka brokers advertising SASL handshake support are checked with read-only mechanism negotiation before Metadata, avoiding an unauthenticated Metadata request on SASL listeners; legacy fallbacks remain available.

After verified PostgreSQL credentials, a read-only SQL probe can add `(backend:PostgreSQL)` and `server_implementation` evidence to JSON. This identifies the SQL-reported backend and does not rule out a proxy. When `--database pgbouncer` is explicitly selected, `SHOW VERSION` can instead confirm `(proxy:PgBouncer)`. Unknown implementations retain the compatible endpoint label; anonymous mass detection sends no additional identity queries. Redis Insight detection accepts the official Docker, Redis Stack, Electron and VS Code build mappings, together with a real product page and valid version; desktop/extension mappings have contract coverage, while Docker and Redis Stack have live coverage.

Supported HTTP modules and UIs can pass an anonymous keep-alive connection from async detection to synchronous authentication or data reads. At most 64 connections wait for this handoff per command, also bounded by the synchronous worker count and available file descriptors. Connections carrying credentials or cookies are excluded. If a transferred connection closes, only its first GET/HEAD may reconnect once; POST and execution requests are never replayed by this mechanism. PostgreSQL can keep a completed session for subsequent reads under the same user, database and TLS policy; each credential candidate still authenticates independently. MongoDB reuses the verified synchronous client. Spray shares the handoff budget across queued targets, and exporters reuse prefetch connections without adding callback retries.

## Default credential checks

`--defcreds` tries product-specific weak candidates only after detection. The table lists the actual candidates; it is not a list of guaranteed factory passwords. Use `portainer` for panel authentication; `docker` checks Docker Engine only.

| Module | Credential pairs checked |
| --- | --- |
| Grafana | `admin:admin`, `admin:changeme`, `admin:grafana`, `admin:password`, `grafana:grafana`, `grafana:password`, `root:password`, `root:root`, `user:password`, `user:user`, `admin:12345678` |
| MinIO | `minioadmin:minioadmin`, `minio:minio123`, `minioadmin:minio123`, `minioadmin:password`, `admin:admin`, `admin:minioadmin`, `admin:password`, `root:minioadmin`, `root:password`, `minio:minio`, `access:secret`, `minioadmin:12345678` |
| Proxmox | `admin@pam:admin`, `admin@pve:admin`, `admin@pve:password`, `root@pam:admin`, `root@pam:changeme`, `root@pam:password`, `root@pam:proxmox`, `root@pam:Proxmox123`, `root@pam:root`, `root@pam:toor`, `root@pam:12345678` |
| Postgres | `admin:admin`, `admin:password`, `admin:postgres`, `dev:dev`, `pgbouncer:pgbouncer`, `pgbouncer_exporter:pgbouncer_exporter`, `pgsql:pgsql`, `postgres:admin`, `postgres:changeme`, `postgres:password`, `postgres:postgres`, `service:service`, `test:test`, `user:password`, `user:user`, `postgres:12345678` |
| MongoDB | `admin:admin`, `admin:changeme`, `admin:mongo`, `admin:mongodb`, `admin:password`, `dev:dev`, `mongo:mongo`, `mongo:password`, `mongodb:mongodb`, `mongodb:password`, `root:admin`, `root:mongo`, `root:mongodb`, `root:password`, `root:root`, `test:test`, `user:password`, `user:user`, `admin:12345678` |
| Oracle | `admin:admin`, `admin:changeme`, `admin:oracle`, `admin:password`, `dbsnmp:dbsnmp`, `dev:dev`, `hr:hr`, `outln:outln`, `pdbadmin:oracle`, `pdbadmin:pdbadmin`, `scott:scott`, `scott:tiger`, `sys:change_on_install`, `sys:oracle`, `sys:sys`, `system:manager`, `system:oracle`, `system:system`, `test:test`, `user:user`, `system:12345678` |
| ClickHouse | `admin:admin`, `admin:changeme`, `admin:password`, `clickhouse:clickhouse`, `clickhouse:password`, `default:<empty>`, `default:changeme`, `default:clickhouse`, `default:default`, `default:password`, `root:password`, `root:root`, `user:password`, `user:user`, `default:12345678` |
| Redis | `admin:admin`, `admin:changeme`, `admin:password`, `default:changeme`, `default:default`, `default:password`, `default:redis`, `dev:dev`, `redis:changeme`, `redis:password`, `redis:redis`, `root:password`, `root:root`, `service:service`, `test:test`, `user:password`, `user:user`, `default:12345678` |
| etcd | `admin:admin`, `admin:changeme`, `admin:etcd`, `admin:password`, `etcd:etcd`, `etcd:password`, `root:admin`, `root:etcd`, `root:password`, `root:root`, `root:rootpass`, `service:service`, `user:password`, `user:user`, `root:12345678` |
| Elastic/OpenSearch | `admin:admin`, `admin:changeme`, `admin:password`, `elastic:changeme`, `elastic:elastic`, `elastic:password`, `kibana:changeme`, `kibana:kibana`, `logstash:logstash`, `logstash_system:changeme`, `opensearch:opensearch`, `opensearch:password`, `admin:12345678`, `elastic:12345678` |
| gRPC | Basic: `admin:admin`, `admin:changeme`, `admin:password`, `dev:dev`, `grpc:admin`, `grpc:grpc`, `grpc:password`, `guest:guest`, `root:admin`, `root:password`, `root:root`, `service:password`, `service:service`, `test:test`, `user:password`, `user:user`, `admin:12345678`.<br>Bearer tokens: `admin`, `changeme`, `default-token`, `grpc`, `secret`, `token`. |
| Kafka | `admin:admin`, `admin:admin-secret`, `admin:changeme`, `admin:kafka`, `admin:password`, `broker:broker`, `broker:brokerpass`, `client:client`, `kafka:admin`, `kafka:changeme`, `kafka:kafka`, `kafka:password`, `kafka:zookeeper`, `service:password`, `service:service`, `user:password`, `user:user`, `admin:12345678` |
| ZooKeeper | `admin:admin`, `admin:changeme`, `admin:kafka`, `admin:password`, `admin:zookeeper`, `broker:broker`, `broker:brokerpass`, `client:client`, `dev:dev`, `guest:guest`, `hadoop:hadoop`, `kafka:changeme`, `kafka:kafka`, `kafka:password`, `kafka:zookeeper`, `root:admin`, `root:password`, `root:root`, `root:rootpass`, `root:zookeeper`, `service:password`, `service:service`, `solr:solr`, `super:super`, `test:test`, `user:password`, `user:user`, `user1:12345`, `zk:password`, `zk:zk`, `zk:zookeeper`, `zookeeper:admin`, `zookeeper:password`, `zookeeper:zookeeper`, `admin:12345678` |
| Keeper | `admin:admin`, `admin:changeme`, `admin:clickhouse`, `admin:keeper`, `admin:password`, `clickhouse:changeme`, `clickhouse:clickhouse`, `clickhouse:keeper`, `clickhouse:password`, `default:<empty>`, `default:changeme`, `default:clickhouse`, `default:default`, `default:password`, `keeper:changeme`, `keeper:clickhouse`, `keeper:keeper`, `keeper:password`, `root:clickhouse`, `root:keeper`, `root:password`, `root:root`, `service:password`, `service:service`, `user:password`, `user:user`, `default:12345678` |
| Airflow | `airflow:airflow`, `admin:admin`, `admin:airflow`, `airflow:admin`, `airflow:password`, `airflow:changeme`, `airflow:airflow123`, `admin:password`, `admin:changeme`, `admin:airflow123`, `root:root`, `root:password`, `user:user`, `user:password`, `test:test`, `dev:dev`, `service:service`, `guest:guest`, `admin:12345678` |
| Jenkins | `admin:admin`, `admin:changeme`, `admin:jenkins`, `admin:password`, `admin:admin123`, `admin:12345678`, `jenkins:jenkins`, `jenkins:password`, `jenkins:changeme`, `jenkins:admin`, `root:root`, `root:password`, `user:user`, `user:password`, `test:test`, `dev:dev`, `guest:guest`, `service:service` |
| GitLab | `root:root`, `root:password`, `root:admin`, `root:changeme`, `root:gitlab`, `root:admin123`, `admin:admin`, `admin:password`, `admin:changeme`, `admin:gitlab`, `gitlab:gitlab`, `gitlab:password`, `gitlab:admin`, `user:user`, `user:password`, `test:test`, `guest:guest`, `dev:dev`, `root:12345678` |
| Harbor | `admin:Harbor12345`, `admin:harbor`, `admin:harbor123`, `admin:Harbor123`, `harbor:harbor`, `harbor:password`, then `admin:admin`, `admin:password`, `admin:changeme`, `admin:admin123`, `admin:123456`, `root:root`, `root:password`, `root:admin`, `root:changeme`, `user:user`, `user:password`, `test:test`, `guest:guest`, `dev:dev`, `service:service`, `admin:12345678` |
| Nexus | `admin:admin123`, `nexus:nexus`, `admin:nexus`, `admin:nexus123`, `admin:sonatype`, `nexus:password`, `nexus:admin`, then `admin:admin`, `admin:password`, `admin:changeme`, `admin:123456`, `root:root`, `root:password`, `root:admin`, `root:changeme`, `user:user`, `user:password`, `test:test`, `guest:guest`, `dev:dev`, `service:service`, `admin:12345678` |
| Portainer | `admin:admin`, `admin:password`, `admin:12345678`, `admin:portainer`, `admin:portainer123`, `admin:portainer1234`, `admin:Portainer123!`, `admin:changeme`, `admin:changeit`, `admin:admin123`, `admin:admin1234`, `admin:admin12345`, `admin:admin123456`, `admin:Admin123!`, `admin:Password1`, `admin:Password1!`, `admin:Password123`, `admin:Password123!`, `admin:123456789`, `admin:1234567890`, `portainer:portainer`, `portainer:portainer123`, `portainer:Portainer123!`, `portainer:password`, `portainer:12345678`, `root:root`, `root:portainer`, `root:password`, `root:12345678`, `administrator:administrator`, `administrator:password`, `administrator:admin` |
| Docker Registry | `registry:registry`, `registry:password`, `registry:admin`, `registry:changeme`, `registry:registry123`, `docker:docker`, `docker:password`, then `admin:admin`, `admin:password`, `admin:changeme`, `admin:admin123`, `admin:123456`, `root:root`, `root:password`, `root:admin`, `root:changeme`, `user:user`, `user:password`, `test:test`, `guest:guest`, `dev:dev`, `service:service`, `admin:12345678` |
| KubeAPI | `admin:admin`, `admin:password`, `root:root`, `root:password`, `kubeadmin:kubeadmin`, `kubernetes:kubernetes`, `user:user`, `test:test`, `admin:12345678` |
| RabbitMQ | `admin:admin`, `admin:changeme`, `admin:password`, `admin:rabbitmq`, `guest:guest`, `guest:password`, `rabbitmq:admin`, `rabbitmq:password`, `rabbitmq:rabbitmq`, `root:password`, `root:root`, `service:password`, `service:service`, `test:test`, `user:password`, `user:user`, `admin:12345678` |

For confirmed UI surfaces, `--defcreds` also considers these weak pairs, with
duplicates removed from the module catalog:

| UI | Additional pairs |
| --- | --- |
| mongo-express | `admin:pass`, `admin:admin`, `admin:password` |
| Kibana | `elastic:changeme`, `elastic:elastic`, `kibana:kibana` |
| OpenSearch Dashboards | `admin:admin`, `admin:password` |
| MinIO Console | `minioadmin:minioadmin`, `admin:admin` |
| pgAdmin 4 | `admin@example.com:admin`, `admin@admin.com:admin` |
| Redis Insight | No native UI password. `redis:password`, `admin:admin` apply only if a confirmed reverse proxy Basic challenge protects the UI. |

`consul`, `keycloak`, `nomad`, `jupyter`, and `qdrant` have no `--defcreds`; use token/API-key options. KubeAPI tests pairs only if Basic is advertised. ZooKeeper/Keeper need a protected znode: `credentials unverified` does **not** mean a wrong password. Rate limiting or account lock stops further attempts.

Kibana and OpenSearch Dashboards verify a matching user identity against an anonymous request and one control request with a random incorrect password. The control adds one authentication attempt for each new username on a target and is reused for that user's subsequent credential pairs during the run. If the control also authenticates, or its result is unavailable, the pair remains unverified. A rate-limited control stops further attempts. Full details are retained in JSON.

## CVE assessment

Every audit command accepts `--enum-cve`. Version matching uses a bundled offline catalog; supported product checks collect confirmation evidence from the selected target. The catalog contains **226 records** (revision `2026-12-03`):

| Product | CVEs | Product | CVEs |
| --- | ---: | --- | ---: |
| GitLab | 72 | PostgreSQL | 23 |
| Redis | 23 | Airflow | 11 |
| Grafana | 11 | Nexus Repository | 11 |
| MongoDB | 8 | Elasticsearch | 6 |
| Keycloak | 5 | MinIO | 5 |
| Qdrant | 5 | RabbitMQ | 4 |
| ClickHouse | 3 | Valkey | 3 |
| ZooKeeper | 2 | Docker Engine | 2 |
| Harbor | 2 | Jenkins | 2 |
| Oracle Database | 2 | etcd | 1 |
| Grafana Enterprise | 1 | Grafana Image Renderer | 1 |
| Consul | 1 | Jenkins Allure plugin | 1 |
| Jenkins WSO2ID OAuth plugin | 1 | Kubernetes | 1 |
| OpenSearch | 1 | pgAdmin 4 | 1 |
| Proxmox VE | 1 | | |
| Vault / Vault Enterprise | 1 / 1 | Nomad / Nomad Enterprise | 1 / 1 |
| Jupyter Server | 1 | Apache Spark | 1 |
| Hadoop YARN ResourceManager | 1 | Portainer | 1 |
| Wazuh Manager | 1 | Wazuh Dashboard plugin | 1 |
| Zabbix frontend | 1 | Veeam Backup & Replication | 1 |
| Splunk Enterprise | 1 | Graylog Server | 1 |
| Fleet | 1 | NetBox | 1 |
| **Total** | **226** | | |

AWX and KSC additionally use a separate **7-record product advisory section**
(5 distinct CVEs). It includes reviewed upstream AWX 24.6.1 issues and KSC
Windows local, installer and Web Console component advisories. This does not
relax the main catalog's High/Critical network policy. Unreviewed AWX releases
remain unknown; Automation Controller RPM versions are not mapped to AWX.
An API account does not prove local OS access. Installer artifacts, Network
Agent and Web Console require their own observed versions and conditions;
GetStaticInfo's server version never supplies them. The current KSC server API
does not provide this independent package inventory: missing evidence remains
visible in JSON as `coverage_incomplete`, not a claim that the components are
safe. Web Console Brotli CVSS is the upstream component score; the product
advisory describes DoS, not confirmed network RCE. No exploit, installation,
notification test or resource-changing request is performed by these checks.

Known-version matches mean *potentially affected*, not confirmed exploitability; backports and configuration matter. With an unknown version, catalogued CVEs from the last four years appear as yellow speculative findings. The window uses publication dates or a conservative CVE-year fallback. `PR:L` requires verified anonymous access or explicit credentials, not merely `--defcreds`; elevated-permission entries are omitted when the version is unknown. Some Nexus, Grafana and Keycloak entries have additional prerequisites that version matching does not prove. The catalog focuses on High/Critical network issues other than pure DoS. Generic Docker Registry and gRPC have no product match; Kafka broker lacks an exact release and Keeper has no entries. UI-only targets use their own product/version. JSON includes ranges, fixes, CVSS and references.

Jenkins and Grafana retain visible plugin inventories for CVE assessment, including each component's own version and activation evidence. Jenkins CVE inventory retains entries beyond the normal display limit. Returned Elasticsearch/OpenSearch plugin inventories remain node-scoped. Missing or denied inventory is recorded explicitly; a plugin never inherits its server's version, and an unmapped component is not declared safe. Grafana lists are scoped to the selected organization and role.

Additional checks read normal component/API metadata on the selected product origin, using the lifecycle's transport/TLS/proxy and URL prefix. They create no resources, execute no commands and perform no exploitation probes. For example, Grafana reads plugin metadata, while MinIO reuses already returned Admin API facts about the deployment.

JSON separates `version_status`, `assessment` and `verification`, with full reasons and component sources. Establishing advisory conditions does not prove exploitability. Timeout, denied access, malformed or ambiguous responses remain unverified; an unavailable check does not prove absence. A version outside the advisory range is recorded separately from a dynamic negative check. Renderer tokens, a configured WSO2 security realm and elevated permissions are independent prerequisites; a valid product login does not establish them. Full component/check diagnostics are also available in `--debug`.

## Web UI coverage

These are product-specific HTTP probes, not browser automation. UI login never proves backend credentials.

| Module | Covered web UI / API | Surface |
| --- | --- | --- |
| `airflow` | Airflow webserver/API | Native |
| `portainer` | Portainer web/API and proxied environment inventory | Native |
| `spark` | Standalone Master UI and submission REST | Native |
| `yarn` | Hadoop YARN ResourceManager UI/API | Native |
| `elastic` | Kibana, OpenSearch Dashboards | Related panels |
| `gitlab` | GitLab web/API and Container Registry | Native |
| `grafana` | Grafana web/API | Native |
| `harbor` | Harbor portal/API | Native |
| `jenkins` | Jenkins web/API | Native |
| `jupyter` | Jupyter Server / Notebook API | Native |
| `nomad` | Nomad HTTP API | Native |
| `vault` | Vault HTTP API | Native |
| `kafka` | Kafbat UI, Provectus Kafka UI, AKHQ, Redpanda Console | Related panels |
| `keycloak` | Realm/OIDC endpoints and token-authorized Admin API | Native web/API |
| `kubeapi` | Kubernetes Dashboard | Related panel |
| `minio` | MinIO Console | Related panel |
| `mongodb` | mongo-express | Related panel |
| `nexus` | Nexus Repository web/API | Native |
| `postgres` | pgAdmin 4, PostgREST | Related UI/API |
| `proxmox` | Proxmox VE web/API | Native |
| `rabbitmq` | RabbitMQ Management UI/API | Native |
| `redis` | Redis Insight | Related panel |

Kafka also detects Kafka REST Proxy, Kafka Connect, ksqlDB and Schema Registry. Unbounded UI `--show-*`/`--dump` writes private JSONL files with resumable checkpoints under `.redposture/ui-exports/`; numeric limits keep output inline. Redis Insight has no native UI password; Basic authentication may belong to a proxy.

## Credential spray

`spray` verifies pairs or tokens only after product detection. `--modules` accepts a comma-separated list or `all`.

```bash
redposture spray -t targets.txt --modules airflow,grafana -u admin -p @passwords.txt -o spray-admin.txt
redposture spray -t targets.txt --modules all --pairs pairs.txt --checkpoint spray.sqlite3 -o spray-pairs.txt
redposture spray -t targets.txt --modules keycloak,kubeapi --tokens tokens.txt -o spray-tokens.txt
```

`-u/-p` accept literals or files (`@file` requires an existing file); `--pairs` splits at the first colon. Defaults: two attempts/s per origin, 60 seconds between attempts for the same account/origin. `--resume` does not repeat completed or interrupted attempts. Results expose supplied secrets; output and checkpoint files use mode `0600`. `--module-config` accepts auth/transport settings only. Docker Engine and Keycloak cannot verify username/password pairs; Portainer can.

Spray checkpoints preserve cooldowns and stopped origins on resume. Older checkpoints use conservative account delays because they lack dispatch timestamps and exact redirect origins. ClickHouse discovery resumes only with a matching scan scope and chunk configuration; populated checkpoints without a scope signature require a fresh scan.

## Secret discovery

`--discover` scans readable content and streams findings with their object/path. Storage coverage includes:

| Module | Sources | Scope selectors |
| --- | --- | --- |
| `gitlab` | Project files, branches/history, CI configuration, accessible project/group variables, readable pipeline-schedule definitions/variables/inputs, job logs and artifacts | `--project` |
| `portainer` | Environment/container metadata, stack files, image configurations, container logs and readable Docker configs | `--endpoint` |
| `harbor` | Accessible repositories, image configs, files in OCI layers, readable project webhook policies and global remote-registry configuration | `--repository`, `--image`, `--tag`; global registry config only without these selectors |
| `nexus` | Accessible repositories/assets, image configs and files in OCI layers | `--repository`, `--image`, `--tag`, `--asset` |
| `docker-registry` | Accessible images, configs and files in OCI layers | `--repository`, `--image`, `--tag` |
| `docker` | Existing container/image configurations, environment variables, labels, daemon info already retained by `--system`, and readable Docker Swarm Config contents | `--container` (also reads its image; skips daemon-global sources) |
| `rabbitmq` | Runtime parameters and definitions: connector URIs, policies, queue/exchange/binding arguments; user password hashes excluded | `--vhost` |
| `grafana` | Visible dashboards, readable datasource configuration, permitted decrypted contact-point exports and stored alert rules | Current organization |
| `keycloak` | Visible realm/client configuration, existing client secrets, identity-provider and component configuration | `--realm` or realm URL; otherwise visible realms |
| `postgres` | Readable table/query rows, foreign-server options, visible user-mapping options, subscription connection strings and visible stored-function/procedure definitions | `--database`; explicit table/column/SQL selection excludes global catalogues |
| `clickhouse` | Readable table content, returned table DDL/engine configuration and dictionary source descriptions; server-rendered `[HIDDEN]` is partial visibility, not a recovered password | Database/table `--discover-exclude` patterns apply to metadata; column exclusions apply to data scans |
| `yarn` | Visible application metadata and typed properties returned by the confirmed ResourceManager's `/conf`; server-redacted values leave visibility partial | Confirmed ResourceManager origin and current access context |
| `qdrant` | Selected collection point payloads and full returned collection configuration, including custom metadata | `--collection` |
| `redis` | Readable key values and effective server parameters returned by read-only `CONFIG GET *` | Explicit `--key` selection excludes server configuration |
| `mongodb` | Readable documents and server-returned startup options from read-only admin `getCmdLineOpts` | Selected database/collection scopes documents; server options use the selected client identity |
| `kubeapi` | Readable Secrets/ConfigMaps and literal `env.value`, container command/args and annotations in accessible workload manifests; references are not expanded | `--namespace` limits workload and object lists |
| `vault` | KV v1/v2 values and readable retained KV v2 versions; inaccessible metadata or deleted versions leave coverage partial | `--mount`, `--path` |
| `kafka` HTTP surfaces | Kafka Connect configurations and Schema Registry schemas across retained versions, including readable soft-deleted versions | Detected Connect/Schema Registry API; broker topic selectors do not select these configurations |
| `kafka` broker | Readable broker and topic configuration values from `DescribeConfigs`; sensitive or unset server values remain unavailable | Selected broker session and topic scope |

With no selector, these modules traverse accessible sources until the target deadline. `--discover-time` caps the whole target (default 900 seconds); the CLI has no byte limit. Findings include the full value in TXT and JSON. Network reads and archive expansion use bounded internal portions. A source that cannot be fully streamed, a denied source or a malformed response is reported as `partial` or `unavailable`, never as complete. Hidden values and Swarm secret metadata are not treated as recovered secrets. Panel access and registry access are checked separately.

Recognized credential carriers retain their context: `Connection` contains the original URI or DSN, `SignedURL` contains the complete signed URL, and Basic/cookie findings retain the complete recognized carrier. Percent escapes in a URI remain unchanged: `postgres://qa:p%40ss@db.invalid/db` is reported as that full URI. Related AWS/OAuth fields within the same JSON object produce one `Credentials` finding with a JSON object in `Value`; unrelated neighboring secrets remain separate. Registry `auth` retains its original encoded pair, with the registry location in `Place`. Large values and grouped objects remain backed by temporary disk storage through output.

```bash
redposture gitlab -t https://gitlab.example --token-file token.txt --project team/app --discover -o gitlab_discover_result.txt
redposture nexus -t https://nexus.example -u auditor -p 'password' --repository releases --discover -o nexus_discover_result.txt
```

## Command execution

The newer `--execute COMMAND` paths run the supplied command only when explicitly requested:

| Module | Execution surface / requirements |
| --- | --- |
| `kafka` | Provectus Kafka UI Groovy filters; runs in the UI container, requires a readable topic. Broker and Kafbat execution are unsupported. |
| `portainer` | Docker exec inside an existing container selected by `--endpoint` and `--container`. |
| `proxmox` | Selected `--vm` QEMU guest via QGA, or LXC via a user-ticket console; no guest startup or configuration changes. |
| `jenkins` | Controller Script Console; requires its administrative permission. |
| `consul` | Temporary agent script check; script checks must be enabled. |
| `nexus` | Temporary Groovy script; requires enabled scripting and Script API permissions. |
| `nomad` | Temporary `raw_exec` job, or an existing `--allocation` / `--task`. |
| `jupyter` | Temporary Python kernel; `--execute-via terminal` selects a terminal instead. |
| `spark` | Standalone REST submission; the generated local Python artifact must also be readable at the same path by the cluster. |
| `yarn` | Temporary application; NodeManager logs must be readable to verify command output. |

Use `--execute-timeout` and `--execute-max-bytes` to bound execution and output. TXT uses `Execute Command`, `command=...`, then command output; JSON retains stdout/stderr, exit status, proof and cleanup details. A submission acknowledgment alone does not confirm execution. Temporary resources are cleaned up where supported; cleanup failures remain in the result.

```bash
redposture portainer -t https://portainer.example:9443 --token-file token.txt --endpoint production --container app --execute 'id'
redposture jenkins -t https://ci.example -u auditor --api-token-file token.txt --execute 'id'
redposture kafka -t http://kafka-ui.example:8080 --execute 'id'
```

## Module examples

### Wazuh

Use `wazuh --surface manager`, `--surface indexer` or `--surface dashboard` with the
endpoint you administer and a dedicated audit account. Select the surface explicitly
when it requires authentication before revealing the product. `auto` checks
Manager and Dashboard on the given origin, with HTTPS port 443 as its default.
The report shows the verified
caller and available inventory, such as the visible agent count for Manager and
cluster health for Indexer. Use `--tls-ca` to trust your deployment's CA and
`--enum-cve` for advisory matching. The JSON report carries both product and engine
version evidence. Indexer can report the OpenSearch compatibility version, and the
Dashboard status API can report the host's OpenSearch Dashboards version. Wazuh
package versions remain unknown unless the component provides explicit evidence.

`--defcreds` checks each candidate in a separate context; `--show-inventory` lists
visible agents, indices or Dashboard API-host metadata. `--discover` reads Manager
configuration, Indexer settings/pipelines/repositories, or Dashboard setup and API
hosts on the selected surface. Dashboard's host API omits saved passwords; this
is reported as partial coverage. Returned host addresses are not followed.


Replace example targets and credentials. Add `--defcreds` or `--enum-cve` where supported. Modules with `--discover` have no cumulative byte limit and use 15 minutes per target by default; incomplete runs are marked `partial`.

### Airflow

```bash
redposture airflow -t https://airflow.example:8080 -u auditor -p 'password' --show-dags --show-keys --show-connections --discover
redposture airflow -t https://airflow.example:8080 -u auditor -p 'password' --dump
redposture airflow -t https://airflow.example:8080 -u auditor -p 'password' --dump --dag example --key warehouse_password --connection warehouse
redposture airflow -t https://airflow.example:8080 -u auditor -p 'password' --show-dagsources
redposture airflow -t https://airflow.example:8080 -u auditor -p 'password' --dagsource FILE_TOKEN --dump
```

`--dump` reads DAG source, Variables and Connections; without selectors it reads all three. For `--discover`, the default deadline is 15 minutes per target.

`--show-dagsources` lists source IDs, paths and associated DAGs; add `--dump` for all source code. `--dagsource` selects one or more sources: use `file_token` on Airflow 2 or `dag_id` on Airflow 3.

### ClickHouse

```bash
redposture clickhouse -t db.example -u auditor -p 'password' --show-databases --show-tables --discover
```

### Consul

```bash
redposture consul -t http://consul.example:8500 --keys --services --agents
redposture consul -t http://consul.example:8500 --token "$CONSUL_TOKEN" --key app/config --dump
redposture consul -t http://consul.example:8500 --token "$CONSUL_TOKEN" --discover
```

Unscoped `--discover` also reads service-mesh config entries and the selected local agent’s service/check definitions using the same request credentials. It scans returned metadata, notes, output and definition fields without following registered addresses or running health checks. An explicit `--key` keeps discovery within that KV selection. ACL-filtered lists, unsupported entry kinds and incomplete responses remain visible as partial coverage; completed findings are retained.

### Docker

```bash
redposture docker -t http://docker.example:2375 --containers --images --system
redposture docker -t https://docker.example:2376 --tls-ca ca.pem --tls-cert client.pem --tls-key client.key --containers
redposture docker -t http://docker.example:2375 --container billing-api --discover
```

### Portainer

```bash
redposture portainer -t https://portainer.example:9443 --defcreds
redposture portainer -t https://portainer.example:9443 -u admin -p 'password' --show-endpoints --show-containers --show-images --show-networks --show-volumes --show-system --discover --enum-cve
redposture portainer -t https://portainer.example:9443 --token-file token.txt --endpoint production --show-containers
```

Pairs are verified through the current-user identity API; access tokens and JWT
use their own headers. `--endpoint` selects one environment by ID or exact name.
Panel access does not validate Docker Engine credentials. Portainer support moved
from `docker` to `portainer`; Docker Engine ports and mTLS options stay in `docker`.

### Spark / Hadoop YARN

```bash
redposture spark -t http://spark.example:8080 --show-workers --show-apps --discover --enum-cve
redposture spark -t http://spark.example:6066 --probe-submit
redposture yarn -t http://yarn.example:8088 --show-apps --show-nodes --show-metrics --discover --enum-cve
redposture yarn -t http://yarn.example:8088 --probe-submit
```

Spark and YARN are separate products. Discovery reads exposed metadata; neither
has a portable password verifier or `--defcreds`. Native Spark RPC on 7077 is not
an HTTP surface: use UI 8080 or REST 6066. Inventory snapshots are capped at 5,000
items and explicitly report partial coverage when a cap is reached.
`--probe-submit` sends an invalid Spark create request or allocates a YARN
application ID. It never submits a job or starts a driver; `RCE:potential` does
not prove execution permission. YARN CVE-2021-25642 additionally requires access
to the scheduler's ZooKeeper configuration store.

[Isolated local fixtures and commands](tests/fixtures/cluster_panels/README.md).

### Elastic / OpenSearch

```bash
redposture elastic -t https://search.example:9200 -u auditor -p 'password' --show-cluster --show-user --discover
```

For each verified credential, Elastic shows resource access and tests document write/delete in a unique temporary index, then removes the index. `Unknown` means the probe could not prove that permission; a cleanup failure names the temporary index.

`--show-capabilities` also measures an anonymous or supplied request context and runs the same owned write/delete checks. Completed checks for a verified credential are reused. Results in `request_capabilities` describe those operations separately from credential verification.

```bash
redposture elastic -t https://search.example:9200 --show-capabilities
redposture elastic -t https://search.example:9200 -u auditor -p 'password' --endpoint '/_nodes/settings' --discover
redposture elastic -t https://search.example:9200 -u auditor -p 'password' --endpoint '/_cluster/settings?include_defaults=true' --dump --discover
redposture elastic -t https://dashboards.example:5601 -u auditor -p 'password' --endpoint '/_cluster/settings' --dump
```

`--endpoint` selects one API response: `--discover` scans only that response, while `--dump` prints its complete body. Combining them reuses the response; normal detection and identity checks still run. Manual endpoint requests use GET, including through the Kibana or OpenSearch Dashboards Console proxy. An unavailable verifier does not discard supplied credentials, and an API response never upgrades their verdict. Proxy login or route errors remain separate from backend permission evidence.

### etcd

```bash
redposture etcd -t http://etcd.example:2379 -u root -p 'password' --show-keys 20 --dump 10
```

### GitLab

```bash
redposture gitlab -t https://gitlab.example --token "$GITLAB_TOKEN" --registry-token "$REGISTRY_TOKEN" --show-images
```

`--token` authenticates to GitLab web/API; `--registry-token` authenticates to its Container Registry. SSO, CAPTCHA or rate limiting stops web credential attempts. `registry/2.0` identifies the OCI protocol, not the product version.

GitLab `--discover` reads accessible pipeline schedules within the selected projects, including inactive schedules. It scans returned definitions, variables and version-supported inputs without running a pipeline. A role that can view a schedule may still receive no variables; that leaves discovery partial and does not make its token invalid.

### Grafana

```bash
redposture grafana -t https://grafana.example -u auditor -p 'password' --show-datasources
```

### Keycloak

```bash
redposture keycloak -t https://id.example/auth --enum-realms
redposture keycloak -t https://id.example --token-file token.txt --show-realms --show-clients
redposture keycloak -t https://id.example --token-file token.txt --realm production --discover
```

`master` is checked by default; `--enum-realms` tests up to 32 candidate names. A token unlocks Admin API realm/client settings and may reveal the exact version. A generic SSO page or UI theme alone does not identify Keycloak or its version.

### Jenkins

```bash
redposture jenkins -t https://ci.example/jenkins -u auditor --api-token-file token.txt --show-jobs --show-builds 3 --show-plugins --show-nodes --show-queue --show-artifacts 20
```

Jenkins confirms credentials through its identity endpoint. `--show-artifacts` lists names and sizes without downloading content; visibility follows account permissions.

### Vault, Nomad and Jupyter

```bash
redposture vault -t https://vault.example:8200 --token-file token.txt --show-mounts --show-auth --enum-cve
redposture vault -t https://vault.example:8200 --token-file token.txt --mount secret --discover
redposture nomad -t http://nomad.example:4646 --token-file token.txt --namespace default --show-jobs --show-nodes --show-members --discover --enum-cve
redposture jupyter -t http://notebooks.example:8888 --token-file token.txt --show-contents --show-sessions --show-kernels --discover --enum-cve
```

Vault `--defcreds` checks the common development token `root`; acceptance does not prove dev mode. Nomad verifies tokens through ACL token-self; Jupyter requires a protected API becoming readable, so arbitrary tokens on an open server remain unverified. Inventory and discovery readers use read-only requests: KV v1/v2 secrets, Nomad job specifications and Variables in the selected namespace, and Jupyter notebook or ordinary file contents within `--path`. Jupyter file models support UTF-8 text and MIME-wrapped base64; large bodies and the traversal queue are retained on temporary disk. Nomad Variables catalogue access and actual `Items` reads have separate coverage; an empty catalogue does not prove permission to read variable values. Explicit Nomad `--probe-submit` registers and purges a stopped job; `--execute` runs a command in a temporary `raw_exec` job, or in `--allocation` / `--task`. Jupyter `--execute` uses a new Python kernel, with `--execute-via terminal` available separately; `--show-terminals` lists existing terminals. Execution reports stdout, stderr and exit code and removes its own temporary resources. Use `--execute-timeout` and `--execute-max-bytes` to bound execution and captured output. Terminal output merges stdout/stderr. See the [local labs and commands](tests/fixtures/token_apis/README.md). Denied branches and safety limits mark discovery `partial`. Vault/Nomad CVE ranges distinguish Community and Enterprise editions; unresolved edition is not guessed.

The Jupyter audit actively checks `(rce:...)` using a harmless marker command in a temporary kernel or terminal, then removes its own resource. Automatic probes discover available Python kernel specifications and honor an explicit `--kernel` or `--execute-via`. Their timeout follows `--execute-timeout` (default 30 seconds). `True` requires a successful correlated command result; `False` means access was denied or the supported execution surface was unavailable. Transport failures and incomplete results remain `unknown`, with full probe and cleanup diagnostics in `--debug` and JSON.

### gRPC

```bash
redposture grpc -t targets.txt --analyze
redposture grpc -t grpc.example --token "$GRPC_TOKEN" --openapi
redposture grpc -t grpc.example --invoke /grpc.health.v1.Health/Check --data '{"service":""}'
```

### Kafka

```bash
redposture kafka -t targets.txt --show-topics
redposture kafka -t kafka.example -u auditor -p 'password' --topic events --dump 10
redposture kafka -t kafka.example -u producer -p 'password' --topic audit.events --write-message 'test event'
redposture kafka -t http://kafka-ui.example:8080 -u auditor -p 'password' --show-clusters --show-topics --show-brokers --show-consumer-groups
```

Kafka UI and broker credentials are verified separately. `--show-topics` without a count lists all visible topics. UI `--dump` without `--topic` reads all visible topics to a resumable file; `--dump N` keeps a bounded inline result. Older Provectus UI versions page by partition offset up to an end-offset snapshot. Incomplete reads are marked `partial`.

`--probe-write` appends an audit marker; `--write-message` or `--write-file` sends one record to `--topic` (binary limit: 1 MiB). A lost acknowledgment is unconfirmed and is never retried automatically.

`--probe-topic` tests a real temporary topic lifecycle after verified broker access (anonymous or authenticated). Without this flag, the temporary lifecycle check is not run and its fields are omitted. With the flag, the access/credential line shows `(Topics:N) (Topic create:True/False/unknown) (Topic delete:True/False/unknown)`. The check creates one empty, uniquely named topic and confirms its deletion; it never writes to existing topics. Results belong to each credential pair independently and apply to the generated probe name; name-scoped ACLs can differ for other topic names. An unconfirmed operation stays `unknown`; debug/JSON contain the reason and probe name. If cleanup is unconfirmed, normal output also shows the topic name for manual cleanup. Kafka UI credentials do not run this broker check.

### Keeper

```bash
redposture keeper -t targets.txt
redposture keeper -t keeper.example -u auditor -p 'password' --show-znodes 20 --dump 10
```

Keeper reports anonymous `ddl access:Write/Read/Denied/Absent/Unknown` for `/clickhouse/task_queue/ddl`. Its default write probe creates and deletes an empty ephemeral znode, **not** a DDL task; `Write` does not prove SQL execution. The probe can trigger watches.

`--show-cluster`/`--show-hosts` read existing DDL tasks. `--create-user` queues a hashed `CREATE USER` and confirms success only after a worker response; `--grant-admin` then queues a separate grant. These operations change ClickHouse accounts:

```bash
redposture keeper -t keeper.example:9181 --create-user audituser --create-userpass 'strong-password' --grant-admin
```

Interactive mode asks for cluster/worker selection and `y` confirmation. `--yes` skips prompts. Without a usable DDL task, set `--clickhouse-cluster` and `--clickhouse-host` (optional `--clickhouse-port`, default 9000); a queue above 512 tasks also needs explicit values. Keeper does not infer ClickHouse hosts from its own address. `{cluster}` expands only if configured in ClickHouse.

### KubeAPI

The service summary checks namespace and pod list access automatically. `auth required:True` means neither resource is accessible anonymously; access flags reflect the verified credentials when provided.

```bash
redposture kubeapi -t https://cluster.example:6443 --token "$KUBE_TOKEN" --secrets
```

### MinIO

```bash
redposture minio -t https://minio.example:9000 -u minioadmin -p 'password' --show-buckets --show-objects --discover
```

Credential checks fall back to account-info and, with `--bucket`, bucket location. `--debug` shows each probe's HTTP status, S3 error code and verdict.

### MongoDB

```bash
redposture mongodb -t mongo.example -u auditor -p 'password' --show-databases --show-collections
```

### Oracle

```bash
redposture oracle -t targets.txt --listener-dump
redposture oracle -t oracle.example --service ORCLPDB1 -u auditor -p 'password' --show-schemas --show-tables --privesc-check
```

Oracle needs the correct service name for database authentication. It uses 64 workers by default, or 128 for plans with at least 1,000 host:port endpoints; `--workers` overrides this profile.

### PostgreSQL

```bash
redposture postgres -t db.example -u auditor -p 'password' --show-databases --show-tables --privesc-check
```

PostgreSQL and ClickHouse `--os-shell` separate stdout/stderr and preview binary output; `:hex`, `:base64` and `:save` expose captured bytes.

PostgreSQL `--discover` also inspects visible connection catalogues through the same authenticated database connections. Hidden user-mapping options and denied subscription fields remain partial; a successful login does not imply permission to read them. Visible stored-function/procedure definitions are also scanned with `pg_get_functiondef` on already opened database connections; routines are never invoked. An explicit table, column or SQL command keeps these database-wide sources outside that selection.

### Proxmox

```bash
redposture proxmox -t https://pve.example:8006 -u auditor@pve -p 'password' --show-nodes --show-users --show-vms
redposture proxmox -t https://pve.example:8006 -u auditor@pve -p 'password' --vm 101 --execute 'id'
```

`--show-vms` lists QEMU VMs and LXC containers and runs a harmless marker to confirm `(execute:True)`. `False` means execution was not confirmed; the reason is shown. `--node` restricts guest selection. QEMU uses Guest Agent; LXC uses its shell console or a root@pam node console with `pct exec`. LXC consoles require a user ticket, not an API token. Guests are never started and their configuration is not changed. `--nodes` and `--users` remain aliases.

Proxmox `--discover` also streams caller-visible global storage configuration and realm details using the same authenticated API context. Explicit `--node` or `--vm` skips these new global sources. Existing node reports may independently contain the same value. Completed findings survive cancellation with partial source accounting; private storage/realm files and server-hidden secrets are not read.

### Qdrant

```bash
redposture qdrant -t http://qdrant.example:6333 --collections
redposture qdrant -t http://qdrant.example:6333 --api-key "$QDRANT_API_KEY" --collection documents --dump 10
```

Qdrant `--discover` streams full returned collection configuration and point payloads within the target's discovery deadline. Async detection is retained: a small successful response adds no request; a genuinely oversized response permits one full GET bound to the same target and credentials. An explicit `--collection` skips the full catalogue retry. Incomplete catalogues do not verify credentials or grant active probes. Large names, values and output remain on disk, including completed findings retained after cancellation. Optional metadata depends on the server version; denied, damaged or timed-out sources remain partial. Ordinary `--dump` without `--discover` retains its existing response limits.

### RabbitMQ

```bash
redposture rabbitmq -t http://rabbitmq.example:15672 -u auditor -p 'password' --enum
redposture rabbitmq -t http://rabbitmq.example:15672 -u auditor -p 'password' --vhost / --discover
```

### Redis / Valkey

For anonymous Redis/Valkey access, the detection line includes `(keys:N)` before the version. The count comes from read-only `DBSIZE` for the current database; denied or unconfirmed counts appear as `(keys:unknown)`.

Redis `--discover` reads effective configuration after the key scan using the same authenticated connection. A denied or unsupported `CONFIG GET` leaves completed key findings intact and marks configuration coverage partial. Explicit `--key` selection reads only that key. The reader does not change configuration or recover values hidden by the server.

```bash
redposture redis -t redis.example -u auditor -p 'password' --show-keys 20 --dump 10
```

### Harbor

```bash
redposture harbor -t https://harbor.example -u auditor -p 'password' --show-images
```

`--discover` also scans readable webhook policy models for visible or selected projects. Without repository/image/tag selectors it reads global remote-registry configuration when permitted. It does not trigger webhooks or follow their target URLs. Passwords masked by Harbor remain unavailable and produce a `server_redacted` partial reason; visible fields are scanned in full.

### Nexus

```bash
redposture nexus -t https://nexus.example -u auditor -p 'password' --show-repositories --show-images --show-assets
redposture nexus -t https://nexus.example -u auditor -p 'password' --asset '/team/app.jar'
```

`nexus --discover` also reads returned repository configuration with the selected credentials. `--repository NAME` narrows this to that repository; asset/image/tag selectors do not expand into global configuration. Values and locations remain complete, while unreadable or malformed responses report partial coverage. Server-side write-only passwords cannot be recovered from the API.

### Docker Registry

```bash
redposture docker-registry -t https://registry.example -u auditor -p 'password' --show-images
```

`docker-registry` accepts a plain OCI Registry; use `harbor`, `nexus` or `gitlab` for those products. `--show-images` lists Docker images; `nexus --show-repositories` lists Nexus storage repositories. `--show-tags` covers all accessible images unless `--repository NAME` narrows it. `nexus --asset` selects an asset without downloading it. Output follows help order: repositories, images, tags, manifests, metadata, assets, downloads. Protected `/v2/` Basic pairs can be checked even without an auth challenge.

### ZooKeeper

`-u/-p` and `--defcreds` use digest ACL or SASL DIGEST-MD5. A protected znode must confirm access; `credentials unverified` does not prove the password is wrong. Kerberos ticket authentication is separate.

```bash
redposture zookeeper -t zk.example -u auditor -p 'password' --show-znodes 20 --dump 10
```

### Exporters

`collect` and `trigger` discover exporters automatically.

```bash
redposture exporters collect -t targets.txt --deep
redposture exporters trigger -t targets.txt --callback-dns callback.example
redposture exporters trigger -t targets.txt -e mysql --callback-dns callback.example --export-hashcat mysql.hashes
```

Trigger supports Redis, Postgres, Blackbox, Proxmox, MySQL, JSON, Elasticsearch, SNMP and IPMI. It starts callback listeners; `-e` selects exporters, `-s` selects listeners, and `--profiles-file` or exporter-specific auth-module flags add profiles. `CRED!` requires captured credential material, not merely SSRF. MySQL `mysql_native_password` yields a challenge response, not plaintext; SNMPv3/IPMI do not reveal passwords. `-check` can verify captured Redis/Postgres credentials.

MySQL `--export-hashcat [file]` saves unique native-password hashes for hashcat mode 11200; without a filename it uses `mysql_hashes.hashcat`. The file is reset at startup and written immediately as callbacks arrive.

## Development and checks

```bash
git clone https://github.com/MelForze/Redposture.git
cd Redposture
python -m venv .venv
source .venv/bin/activate
python -m pip install -e '.[dev]'
bash scripts/check_before_push.sh --reuse-venvs
```

List local QA sections with `bash scripts/run_full_local_qa.sh --list`, or run all sections with `bash scripts/run_full_local_qa.sh /tmp/redposture_qa_full`.

The optional `detect-performance` section checks detection on deterministic loopback routes, with one warm-up and three measured runs. It reports exact missing/extra/duplicate results, requests, wall/CPU time, first finding, RSS, file descriptors and threads. It runs the real Grafana detector and scheduler with auth/data disabled; these are logical targets on one fixture server, not physical hosts. The fixture's CPU/RSS are included.

```bash
bash scripts/run_full_local_qa.sh /tmp/redposture_detect_profile --section detect-performance
python scripts/profile_detection_performance.py --baseline /path/to/before-source --targets 10000 --model mixed --output /tmp/detect-comparison.json
```

Models are `numeric`, `hostname`, `interim` (HTTP 100 Continue) and `mixed` (DNS, interim replies and 5% slower routes). Both source trees use identical seeds, timeouts, retries and concurrency. Quality failures always fail the profile. With a baseline, a timing regression requires at least three measurements, a median increase over 25% and 0.25 seconds, exceeding three times the observed range. Without a baseline the profile checks quality and records timings; it does not claim absence of a performance regression. Use fresh artifact paths and run profiles separately from stands or CI.

For repeated large profiles on macOS, use `--container-image python:3.12.14-slim` to avoid carrying TCP `TIME_WAIT` between measurements. The image must already exist locally; each run uses a fresh network namespace, 2 CPUs and 768 MiB, with external networking disabled. The QA section accepts the same setting through `REDPOSTURE_PROFILE_CONTAINER_IMAGE`.

`spray --debug` reports separate detect and credential-worker limits, active phases,
queue/slot counts and periodic progress. JSON diagnostics go to stderr; saved
credential results remain unchanged. Observers and the reporter are disabled
without `--debug`; diagnostic service times are summed work, not wall time.

The separate opt-in `module-performance` section compares all 32 detectors in sequential isolated containers. It requires an explicit baseline and measurement image; public auth/data and workflow profiles have their own coverage limits. See [performance profiles](scripts/PERFORMANCE.md) for reproducible commands, quality gates and resource accounting.

For changed-path regression checks, `scripts/check_performance_regressions.py` selects module/protocol representatives, paired detect/auth/data profiles, discover quality and collect/trigger/spray as applicable. It retains the full 32-module inventory, checks exact results and resource limits, and keeps native data-transport boundaries explicit. Use `--plan` to inspect the selection first; the [short-gate instructions](scripts/PERFORMANCE.md#short-regression-gate-for-changed-paths) describe the baseline, isolated image and output requirements. Full CI/QA remains required.

## License

[MIT](LICENSE).
