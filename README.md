# FakeFlow

Obfuscate selective TCP and UDP traffic using Netfilter Queue (NFQUEUE).
Merged and refactored from [FakeHTTP](https://github.com/MikeWang000000/FakeHTTP) and [FakeSIP](https://github.com/MikeWang000000/FakeSIP).


## Quick Start

```
fakeflow -c configs/unicom-qos.jsonc
```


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

See [configs/fakeflow.example.jsonc](configs/fakeflow.example.jsonc) and [configs/unicom-qos.jsonc](configs/unicom-qos.jsonc).


## License

GNU General Public License v3.0
