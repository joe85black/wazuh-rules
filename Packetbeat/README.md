# Packetbeat

Packetbeat is a real-time network packet analyzer that you can use with Wazuh to provide an application monitoring and performance analytics system. Packetbeat completes the Beats platform by providing visibility between the servers of your network.

<div align="center">
    <h2 align="center">Check Out OpenSecure's Tutorial</h3>
    <a href="https://www.youtube.com/watch?v=FhTDkg4346U">
    <img src="https://img.youtube.com/vi/FhTDkg4346U/0.jpg" alt="Video">
  </a>
  
</div>

## [Install Packetbeat](https://www.elastic.co/guide/en/beats/packetbeat/current/packetbeat-installation-configuration.html)

## Ensure packetbeat is outputing to a JSON file on the local filesystem that the Wazuh Agent can collect and send to the manager.

## Files

| File | Contents |
|---|---|
| `200300-packetbeat_rules.xml` | Rules 200300–200312 (7 rules; group `exclude,linux,packetbeat`) |
| `agent.conf` | Configuration snippet |
| `packetbeat.yml` | Configuration |
