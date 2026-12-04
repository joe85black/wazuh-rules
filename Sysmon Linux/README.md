# Sysmon For Linux

Rules and a decoder for [Sysmon for Linux](https://github.com/microsoft/SysmonForLinux): process creation, network connections, file creation, DNS queries and file hashes from Linux endpoints.

**Install `decoder-linux-sysmon.xml` in `/var/ossec/etc/decoders/` together with the rules.** Without it the rules reference fields that don't exist and the manager fails to restart. The bulk installer does this for you.

The [Emerging Threats](../Emerging%20Threats) H2 2026 rules (ChainDrop, LiteLLM, Copy Fail, Zimbra) also use this telemetry.

## Files

| File | Contents |
|---|---|
| `200150-sysmon_for_linux_rules.xml` | Rules 200150–200203 (12 rules; group `linux,sysmon`) |
| `decoder-linux-sysmon.xml` | Decoders (58: `sysmon-linux`, …) |
