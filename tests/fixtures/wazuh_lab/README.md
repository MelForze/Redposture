# Wazuh acceptance stand

Use the single-node configuration from the official `wazuh-docker` tag
`v4.14.11` in a disposable directory. Follow the vendor's certificate and
configuration preparation steps. Apply this directory's Compose override
to replace upstream port bindings with loopback bindings and cap component
resources. The override requires Docker Compose 2.24.4 or newer.
[Official Docker deployment guide](https://documentation.wazuh.com/current/deployment-options/docker/wazuh-container.html)

Use a dedicated Compose project. Verify the resolved image tags, volumes,
ports, CPU and memory settings before starting the project. Published host
ports are 55000 for Manager, 9200 for Indexer and 8443 for Dashboard.

Check each endpoint through the same Wazuh CLI entry point used by operators.
Select the surface explicitly and use the configured account for that
component. A valid Manager session should identify the package and report
visible agent count. Indexer should report cluster health when permitted,
and Dashboard should identify its plugin from the authenticated status and
close the session it owns. Save only inventory results. Use the CA and names
on the generated certificates for the TLS check.

Tear down the dedicated project and its volumes after acceptance. Product
acceptance results and loopback HTTP tests are recorded separately.
