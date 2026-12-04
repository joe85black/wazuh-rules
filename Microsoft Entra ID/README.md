# Microsoft Entra ID

Entra ID Protection risk detections, read from Microsoft Graph by Wazuh's ms-graph module.

## Rules (202600-202699)

Wazuh's own ms-graph rules keep every risk detection at level 3 (99657, 99658). These raise the
ones that matter. Low and hidden risk levels, and detections already dismissed, remediated or
confirmed safe, stay at 3.

| Rule | Level | What it detects |
|---|---|---|
| 202600 | 14 | Risk state confirmed compromised |
| 202601 | 14 | An administrator confirmed the account compromised |
| 202602 | 13 | High-risk detection, still open (users and service principals) |
| 202603 | 12 | Leaked credentials, token issuer anomaly, attempted PRT access or anomalous token, whatever Microsoft's level |
| 202604 | 12 | Medium-risk detection, still open |

## Requirements

Wazuh's [ms-graph module](https://documentation.wazuh.com/current/cloud-security/office365/monitoring-ms-graph-activity.html)
with the identityProtection resource. The app registration needs the Graph application permission
`IdentityRiskEvent.Read.All` (admin consent); full detail needs Entra ID P2.

```xml
<ms-graph>
  <enabled>yes</enabled>
  <only_future_events>yes</only_future_events>
  <curl_max_size>10M</curl_max_size>
  <run_on_start>yes</run_on_start>
  <interval>5m</interval>
  <version>v1.0</version>
  <api_auth>
    <client_id>CLIENT-ID</client_id>
    <tenant_id>TENANT-ID</tenant_id>
    <secret_value>SECRET</secret_value>
    <api_type>global</api_type>
  </api_auth>
  <resource>
    <name>identityProtection</name>
    <relationship>riskDetections</relationship>
    <relationship>servicePrincipalRiskDetections</relationship>
  </resource>
</ms-graph>
```

## Tests

See [`tests/`](../tests/README.md).
