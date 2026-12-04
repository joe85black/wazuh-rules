# AbuseIPDB Integration

Wazuh, paired with a custom integration script, can be configured to send API requests to AbuseIPDB. Coupled with Wazuh rules, the InfoSec team will immediately be made aware when a known aggressive IP has attempted to SSH into one of their servers.

<div align="center">
    <h2 align="center">Check Out OpenSecure's Tutorial</h3>
    <a href="https://www.youtube.com/watch?v=2LmmkvlhPrs">
    <img src="https://img.youtube.com/vi/2LmmkvlhPrs/0.jpg" alt="Video">
  </a>

</div>

## [Tutorial](https://socfortress.medium.com/enriching-login-attempts-with-wazuh-and-abuseipdb-2fd98c34ce23)

## Files

| File | Contents |
|---|---|
| `100651-abuseipdb.xml` | Rules 100651 (1 rule; group `threat_intel`) |
| `custom-abuseipdb.py` | Integration script |
