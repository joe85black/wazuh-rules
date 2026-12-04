# GitHub

Organisation audit-log detections for Wazuh's github module.

## Rules (202300-202399)

Wazuh's own github rules keep most audit events at level 3-9, including a repository made public,
an organisation owner added and branch protection removed. These raise them to 12 and above.

| Rule | Level | What it detects |
|---|---|---|
| 202300 | 13 | Repository made public |
| 202301 | 13 | Organisation owner added, or a member promoted to owner |
| 202302 | 12 | Repository admin added |
| 202303, 202304 | 12 | Repository deleted, transferred |
| 202305 | 12 | Branch protection removed or bypassed |
| 202306 | 12 | Secret scanning turned off (repository, organisation, new repositories) |
| 202307 | 12 | Webhook created |
| 202308 | 12 | GitHub App installed |
| 202309 | 12 | One actor cloned 50 repositories in 10 minutes (needs the audit log's Git events, GitHub Enterprise Cloud only) |

## Requirements

Wazuh's [github module](https://documentation.wazuh.com/current/cloud-security/github/index.html), for example:

```xml
<github>
  <enabled>yes</enabled>
  <interval>1m</interval>
  <time_delay>1m</time_delay>
  <curl_max_size>1M</curl_max_size>
  <only_future_events>yes</only_future_events>
  <api_auth>
    <org_name>ORGANISATION</org_name>
    <api_token>TOKEN</api_token>
  </api_auth>
  <api_parameters>
    <event_type>all</event_type>
  </api_parameters>
</github>
```

`event_type` `all` includes the Git events 202309 counts; `web` leaves them out.

## Tuning

Organisations that install apps or create webhooks often can lower 202307 and 202308 with a
level-3 child for the trusted `github.actor`.

## Tests

See [`tests/`](../tests/README.md).
