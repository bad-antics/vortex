# Vortex Wiki

Welcome to **Vortex** — a Real-time Threat Intelligence Fusion Engine built in Julia.

## Features

| Feature | Description |
|---------|-------------|
| 📡 50+ Feeds | Aggregate threat intel sources |
| 🔗 IOC Correlation | Cross-reference indicators |
| 🤖 ML Analysis | Machine learning threat scoring |
| 📊 Dashboard | Real-time visualization |
| 🔔 Alerts | Configurable alert rules |

## Quick Start

```julia
using Vortex

# Initialize with feeds
engine = FusionEngine(feeds=DEFAULT_FEEDS)

# Correlate an IOC
results = correlate(engine, "192.168.1.100")

# Get threat score
score = threat_score(engine, domain="suspicious.com")
```
