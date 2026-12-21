# Sensors

The first phase uses StackStorm's built-in `core.st2.webhook` sensor. The
Alertmanager and Zabbix webhook receivers are registered by the rules in
`../rules/`, which call `aiops.ingest_event`. No custom polling sensor is
required and no production host is contacted by this pack.

