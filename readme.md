<div align="center">

# qWDTT-linux

VPN client через TURN-серверы VK

`go` `vpn` `turn` `wireguard`

</div>

## install

Requires Go 1.26 or newer:

```sh
go tool mage -d build
```

The build writes `bin/qwdtt`.

## usage

```sh
./bin/qwdtt schema
./bin/qwdtt check config.yaml
```

## configuration

Configuration is YAML validated against `config/schema.json` (JSON Schema).
See `config/schema.json` for the full schema.

Modules (transports, inbounds) are registered via `registry.Registry` with
`APIVersion` compatibility checks.

## license

[GPL-3.0](LICENSE)
