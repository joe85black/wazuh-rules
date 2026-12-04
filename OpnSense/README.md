# opnsense-naxsi-decoder
Custom Wazuh decoder for OPNsense + NGINX + NAXSI plugin

[README First](https://cloudfence.medium.com/opnsense-waf-wazuh-integration-f32e0b83b37)

## Files

| File | Contents |
|---|---|
| `200460-opensense.xml` | Rules 200460–200462 (3 rules; group `nginx,web`) |
| `agent.conf` | Configuration snippet |
| `naxsi-opnsense_decoders.xml` | Decoders (8: `naxsi-opnsense-parent`, …) |
