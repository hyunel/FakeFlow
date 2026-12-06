# FakeFlow

Obfuscate selective TCP and UDP traffic using Netfilter Queue (NFQUEUE).
Merged and refactored from [FakeHTTP](https://github.com/MikeWang000000/FakeHTTP) and [FakeSIP](https://github.com/MikeWang000000/FakeSIP).


## Quick Start

```
fakeflow -c configs/unicom-qos.jsonc
```

<details>
<summary>Docker</summary>

```bash
docker run -d --name fakeflow --restart always \
  --network host \
  --cap-add NET_ADMIN --cap-add NET_RAW --cap-add SYS_NICE \
  -v /path/to/config.jsonc:/etc/fakeflow/config.jsonc:ro \
  ghcr.io/hyunel/fakeflow:latest
```

</details>


## Build

```
make
make debug
make CROSS_PREFIX=aarch64-linux-gnu- STATIC=1
```


## Usage

```
Usage: fakeflow -c <config_file> [options]

Options:
  -c <file>   Path to configuration file (required)
  -t          Validate configuration and exit
  -d          Run in background as a daemon
  -k          Stop running instance (SIGTERM)
  -v          Enable debug logging
  -h          Show this help
```

See [configs/fakeflow.example.jsonc](configs/fakeflow.example.jsonc), [configs/unicom-qos.jsonc](configs/unicom-qos.jsonc), and [docs/unicom-qos-analysis.md](docs/unicom-qos-analysis.md).


## License

GNU General Public License v3.0
