"""
Threat intelligence data structures for Vortex.
"""

# ══════════════════════════════════════════════════════════════════════════════
# THREAT SEVERITY
# ══════════════════════════════════════════════════════════════════════════════

"""
    ThreatSeverity

Severity levels for threats.
"""
@enum ThreatSeverity begin
    SEVERITY_UNKNOWN
    SEVERITY_INFO
    SEVERITY_LOW
    SEVERITY_MEDIUM
    SEVERITY_HIGH
    SEVERITY_CRITICAL
end

"""
Get numeric value for severity.
"""
function severity_value(s::ThreatSeverity)::Float64
    return Dict(
        SEVERITY_UNKNOWN => 0.0,
        SEVERITY_INFO => 1.0,
        SEVERITY_LOW => 3.0,
        SEVERITY_MEDIUM => 5.0,
        SEVERITY_HIGH => 7.0,
        SEVERITY_CRITICAL => 10.0
    )[s]
end

"""
Parse severity from string.
"""
function parse_severity(s::String)::ThreatSeverity
    lower = lowercase(strip(s))
    
    return if lower in ["critical", "crit", "10", "very high"]
        SEVERITY_CRITICAL
    elseif lower in ["high", "hi", "7", "8", "9"]
        SEVERITY_HIGH
    elseif lower in ["medium", "med", "moderate", "5", "6"]
        SEVERITY_MEDIUM
    elseif lower in ["low", "lo", "2", "3", "4"]
        SEVERITY_LOW
    elseif lower in ["info", "informational", "1"]
        SEVERITY_INFO
    else
        SEVERITY_UNKNOWN
    end
end

# ══════════════════════════════════════════════════════════════════════════════
# THREAT CATEGORIES
# ══════════════════════════════════════════════════════════════════════════════

"""
    ThreatCategory

High-level threat categories.
"""
@enum ThreatCategory begin
    THREAT_MALWARE
    THREAT_BOTNET
    THREAT_C2
    THREAT_PHISHING
    THREAT_RANSOMWARE
    THREAT_EXPLOIT
    THREAT_SPAM
    THREAT_APT
    THREAT_DGA
    THREAT_SCANNER
    THREAT_BRUTEFORCE
    THREAT_CRYPTOMINER
    THREAT_RAT
    THREAT_STEALER
    THREAT_DROPPER
    THREAT_BACKDOOR
    THREAT_UNKNOWN
end

"""
Parse threat category from string.
"""
function parse_category(s::String)::ThreatCategory
    lower = lowercase(strip(s))
    
    category_map = Dict(
        "malware" => THREAT_MALWARE,
        "botnet" => THREAT_BOTNET,
        "c2" => THREAT_C2,
        "c&c" => THREAT_C2,
        "command and control" => THREAT_C2,
        "phishing" => THREAT_PHISHING,
        "ransomware" => THREAT_RANSOMWARE,
        "exploit" => THREAT_EXPLOIT,
        "spam" => THREAT_SPAM,
        "apt" => THREAT_APT,
        "dga" => THREAT_DGA,
        "scanner" => THREAT_SCANNER,
        "scan" => THREAT_SCANNER,
        "bruteforce" => THREAT_BRUTEFORCE,
        "brute force" => THREAT_BRUTEFORCE,
        "cryptominer" => THREAT_CRYPTOMINER,
        "miner" => THREAT_CRYPTOMINER,
        "rat" => THREAT_RAT,
        "stealer" => THREAT_STEALER,
        "infostealer" => THREAT_STEALER,
        "dropper" => THREAT_DROPPER,
        "backdoor" => THREAT_BACKDOOR
    )
    
    return get(category_map, lower, THREAT_UNKNOWN)
end

# ══════════════════════════════════════════════════════════════════════════════
# THREAT ACTOR
# ══════════════════════════════════════════════════════════════════════════════

"""
    ThreatActor

Threat actor profile.
"""
struct ThreatActor
    id::UUID
    name::String
    aliases::Vector{String}
    
    # Classification
    actor_type::String  # "nation-state", "criminal", "hacktivist", "insider"
    motivation::String  # "financial", "espionage", "destruction", "ideology"
    sophistication::String  # "low", "medium", "high", "advanced"
    
    # Attribution
    country::Union{String, Nothing}
    first_seen::DateTime
    last_seen::DateTime
    
    # TTPs
    ttps::Vector{String}  # MITRE ATT&CK IDs
    tools::Vector{String}
    malware_families::Vector{String}
    
    # Targets
    target_sectors::Vector{String}
    target_countries::Vector{String}
    
    # References
    external_refs::Dict{String, String}
    description::String
end

"""
Create new threat actor profile.
"""
function create_threat_actor(name::String;
                            aliases::Vector{String}=String[],
                            actor_type::String="unknown",
                            motivation::String="unknown",
                            country::Union{String, Nothing}=nothing)::ThreatActor
    
    return ThreatActor(
        uuid4(),
        name,
        aliases,
        actor_type,
        motivation,
        "medium",
        country,
        now(),
        now(),
        String[],
        String[],
        String[],
        String[],
        String[],
        Dict{String, String}(),
        ""
    )
end

# ══════════════════════════════════════════════════════════════════════════════
# THREAT REPORT
# ══════════════════════════════════════════════════════════════════════════════

"""
    ThreatReport

Intelligence report about a threat.
"""
struct ThreatReport
    id::UUID
    title::String
    description::String
    
    # Classification
    tlp::String  # "white", "green", "amber", "red"
    severity::ThreatSeverity
    confidence::Float64
    
    # Content
    categories::Vector{ThreatCategory}
    iocs::Vector{IOC}
    threat_actors::Vector{String}
    
    # Temporal
    created_at::DateTime
    modified_at::DateTime
    valid_from::DateTime
    valid_until::Union{DateTime, Nothing}
    
    # Source
    source::String
    source_ref::String
    
    # References
    references::Vector{String}
    tags::Vector{String}
end

"""
Create new threat report.
"""
function create_threat_report(title::String;
                             description::String="",
                             tlp::String="amber",
                             severity::ThreatSeverity=SEVERITY_MEDIUM,
                             confidence::Float64=0.7,
                             source::String="manual")::ThreatReport
    
    now_time = now()
    
    return ThreatReport(
        uuid4(),
        title,
        description,
        tlp,
        severity,
        confidence,
        ThreatCategory[],
        IOC[],
        String[],
        now_time,
        now_time,
        now_time,
        nothing,
        source,
        "",
        String[],
        String[]
    )
end

"""
Add IOC to threat report.
"""
function add_ioc!(report::ThreatReport, ioc::IOC)
    push!(report.iocs, ioc)
end

"""
Add category to threat report.
"""
function add_category!(report::ThreatReport, category::ThreatCategory)
    if !(category in report.categories)
        push!(report.categories, category)
    end
end

# ══════════════════════════════════════════════════════════════════════════════
# CAMPAIGN
# ══════════════════════════════════════════════════════════════════════════════

"""
    Campaign

Threat campaign tracking.
"""
struct Campaign
    id::UUID
    name::String
    description::String
    
    # Attribution
    threat_actors::Vector{String}
    
    # Temporal
    first_seen::DateTime
    last_seen::DateTime
    
    # Scope
    target_sectors::Vector{String}
    target_countries::Vector{String}
    
    # Technical
    ttps::Vector{String}
    iocs::Vector{UUID}  # IOC IDs
    malware_used::Vector{String}
    
    # Status
    status::String  # "active", "dormant", "concluded"
    confidence::Float64
end

"""
Create new campaign.
"""
function create_campaign(name::String;
                        description::String="",
                        threat_actors::Vector{String}=String[])::Campaign
    
    now_time = now()
    
    return Campaign(
        uuid4(),
        name,
        description,
        threat_actors,
        now_time,
        now_time,
        String[],
        String[],
        String[],
        UUID[],
        String[],
        "active",
        0.5
    )
end

# ══════════════════════════════════════════════════════════════════════════════
# MALWARE FAMILY
# ══════════════════════════════════════════════════════════════════════════════

"""
    MalwareFamily

Malware family information.
"""
struct MalwareFamily
    id::UUID
    name::String
    aliases::Vector{String}
    
    # Classification
    malware_type::String  # "ransomware", "trojan", "worm", "backdoor", etc.
    platform::String  # "windows", "linux", "android", "ios", "cross-platform"
    
    # Capabilities
    capabilities::Vector{String}
    
    # Indicators
    file_hashes::Vector{String}
    c2_domains::Vector{String}
    c2_ips::Vector{String}
    yara_rules::Vector{String}
    
    # Attribution
    threat_actors::Vector{String}
    
    # Temporal
    first_seen::DateTime
    last_seen::DateTime
    
    # Technical
    description::String
    technical_details::Dict{String, Any}
end

"""
Create new malware family.
"""
function create_malware_family(name::String;
                              malware_type::String="unknown",
                              platform::String="unknown")::MalwareFamily
    
    now_time = now()
    
    return MalwareFamily(
        uuid4(),
        name,
        String[],
        malware_type,
        platform,
        String[],
        String[],
        String[],
        String[],
        String[],
        String[],
        now_time,
        now_time,
        "",
        Dict{String, Any}()
    )
end

# ══════════════════════════════════════════════════════════════════════════════
# SIGHTING
# ══════════════════════════════════════════════════════════════════════════════

"""
    Sighting

Record of IOC observation.
"""
struct Sighting
    id::UUID
    ioc_id::UUID
    
    # Observation
    observed_at::DateTime
    observed_by::String  # Organization/sensor
    
    # Context
    context::String  # Where/how observed
    confidence::Float64
    
    # Location
    source_country::Union{String, Nothing}
    target_country::Union{String, Nothing}
    
    # Count
    count::Int
end

"""
Create new sighting.
"""
function create_sighting(ioc_id::UUID;
                        observed_by::String="automated",
                        context::String="",
                        confidence::Float64=0.7)::Sighting
    
    return Sighting(
        uuid4(),
        ioc_id,
        now(),
        observed_by,
        context,
        confidence,
        nothing,
        nothing,
        1
    )
end

# ══════════════════════════════════════════════════════════════════════════════
# ENRICHMENT DATA
# ══════════════════════════════════════════════════════════════════════════════

"""
    EnrichmentData

Additional context for an IOC.
"""
struct EnrichmentData
    ioc_id::UUID
    enriched_at::DateTime
    provider::String
    
    # Geographic
    geo_country::Union{String, Nothing}
    geo_city::Union{String, Nothing}
    geo_latitude::Union{Float64, Nothing}
    geo_longitude::Union{Float64, Nothing}
    geo_asn::Union{Int, Nothing}
    geo_asn_org::Union{String, Nothing}
    
    # WHOIS
    whois_registrar::Union{String, Nothing}
    whois_created::Union{DateTime, Nothing}
    whois_expires::Union{DateTime, Nothing}
    whois_registrant::Union{String, Nothing}
    
    # DNS
    dns_a_records::Vector{String}
    dns_mx_records::Vector{String}
    dns_ns_records::Vector{String}
    dns_txt_records::Vector{String}
    
    # Reputation
    reputation_score::Float64
    reputation_sources::Dict{String, Float64}
    
    # Raw data
    raw_data::Dict{String, Any}
end
