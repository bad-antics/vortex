"""
    Vortex

Real-time Threat Intelligence Fusion Engine for Julia.
Correlate IOCs across 50+ feeds with ML-powered analysis.

## Features
- Multi-source threat intel aggregation
- Real-time IOC correlation and enrichment
- ML-based threat scoring and clustering
- Attack pattern recognition
- Automated threat hunting
- APT attribution and tracking

## Quick Start
```julia
using Vortex

# Create threat intelligence engine
engine = create_vortex_engine()

# Add threat feeds
add_feed!(engine, alienvault_otx_feed("YOUR_API_KEY"))
add_feed!(engine, abuse_ch_feed())
add_feed!(engine, misp_feed("https://misp.example.com", "API_KEY"))

# Start real-time processing
start!(engine)

# Query for IOC
results = search_ioc(engine, "192.168.1.100")
threat_score = calculate_threat_score(results)

# Hunt for threats
findings = threat_hunt(engine, hunt_query("apt29"))
```
"""
module Vortex

using Dates
using JSON3
using HTTP
using SHA
using Random
using Serialization
using UUIDs
using Logging
using DataStructures
using Statistics
using Printf

# ══════════════════════════════════════════════════════════════════════════════
# VERSION
# ══════════════════════════════════════════════════════════════════════════════

const VORTEX_VERSION = v"0.1.0"

# ══════════════════════════════════════════════════════════════════════════════
# EXPORTS
# ══════════════════════════════════════════════════════════════════════════════

export
    # Version
    VORTEX_VERSION,
    
    # IOC Types
    IOCType, IOC,
    IOC_IP, IOC_DOMAIN, IOC_URL, IOC_HASH_MD5, IOC_HASH_SHA1, IOC_HASH_SHA256,
    IOC_EMAIL, IOC_FILE_PATH, IOC_REGISTRY_KEY, IOC_MUTEX, IOC_USER_AGENT,
    IOC_JA3, IOC_CVE, IOC_YARA_RULE,
    create_ioc, validate_ioc, normalize_ioc,
    
    # Threat Intel
    ThreatFeed, FeedConfig, ThreatReport, ThreatActor,
    add_feed!, remove_feed!, update_feed!, list_feeds,
    fetch_intel, process_intel,
    
    # Feed Providers
    alienvault_otx_feed, abuse_ch_feed, misp_feed,
    virustotal_feed, shodan_feed, censys_feed,
    emerging_threats_feed, feodo_tracker_feed,
    urlhaus_feed, malware_bazaar_feed,
    
    # Engine
    VortexEngine, EngineConfig,
    create_vortex_engine, start!, stop!, status,
    
    # Search & Query
    search_ioc, search_bulk, search_by_type,
    IOCQuery, build_query, execute_query,
    
    # Correlation
    CorrelationResult, CorrelationRule,
    correlate_iocs, find_related, build_graph,
    
    # Scoring
    ThreatScore, ScoringModel,
    calculate_threat_score, score_ioc, score_bulk,
    get_risk_level, explain_score,
    
    # ML Analysis
    ThreatCluster, ClusteringModel,
    cluster_threats, classify_threat,
    predict_attribution, anomaly_detection,
    
    # Enrichment
    EnrichmentProvider, EnrichedIOC,
    enrich_ioc, bulk_enrich,
    geoip_enrich, whois_enrich, dns_enrich,
    passive_dns_enrich, certificate_enrich,
    
    # Threat Hunting
    HuntQuery, HuntResult, HuntRule,
    threat_hunt, create_hunt_rule, schedule_hunt,
    
    # APT Tracking
    APTProfile, Attribution, Campaign,
    track_apt, get_apt_profile, match_ttp,
    
    # Alerts
    AlertRule, Alert, AlertSeverity,
    create_alert_rule, trigger_alert, get_alerts,
    ALERT_CRITICAL, ALERT_HIGH, ALERT_MEDIUM, ALERT_LOW,
    
    # Reports
    ThreatBrief, IntelReport,
    generate_report, generate_brief,
    
    # Storage
    IntelStore,
    store_intel, retrieve_intel, query_store,
    
    # Export
    export_stix, export_misp, export_csv, export_json

# ══════════════════════════════════════════════════════════════════════════════
# INCLUDES
# ══════════════════════════════════════════════════════════════════════════════

# Utilities first (used by other modules)
include("utils/helpers.jl")

# Core IOC handling
include("core/ioc.jl")
include("core/threat.jl")
include("core/engine.jl")

# Feed providers
include("feeds/base.jl")
include("feeds/providers.jl")
include("feeds/parsers.jl")

# Analysis
include("analysis/correlation.jl")
include("analysis/scoring.jl")
include("analysis/clustering.jl")
include("analysis/hunting.jl")

# Enrichment
include("enrichment/providers.jl")

# Alerting
include("alerts/alerting.jl")

# Storage
include("storage/store.jl")

# Export
include("export/formats.jl")

# ══════════════════════════════════════════════════════════════════════════════
# INITIALIZATION
# ══════════════════════════════════════════════════════════════════════════════

function __init__()
    @info "Vortex v$(VORTEX_VERSION) - Threat Intelligence Fusion Engine"
end

end # module
