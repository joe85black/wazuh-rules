# Sophos Integration

[Sophos](https://www.sophos.com/en-us/content/cybersecurity-as-a-service?gclid=a718cb1c9b8313082011a9e528ab9622&gclsrc=3p.ds&msclkid=a718cb1c9b8313082011a9e528ab9622) is an AntiVirus solution that can block malicious software from being executed on your endpoints. Alerts can be ingested via the Sophos Central Siem Integration and ingested into Wazuh. This intetragation assumes you have downloaded the Sohpos Central Siem Integration script found below.

## [Sophos Central Siem Integration Repo](https://github.com/sophos/Sophos-Central-SIEM-Integration)

### Alerts will need to be ingested via a JSON format and written to a file that the Wazuh Manager is collecting for analysis.

## Files

| File | Contents |
|---|---|
| `200700-sophos.xml` | Rules 200700–200706 (7 rules; group `api,health,high,low,medium,sophos,sophos_inventory`) |
| `ossec.conf` | Configuration snippet |
