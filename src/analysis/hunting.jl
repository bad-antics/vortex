"""
Threat hunting queries and rules for Vortex.
"""

# ══════════════════════════════════════════════════════════════════════════════
# HUNT QUERY
# ══════════════════════════════════════════════════════════════════════════════

"""
Hunt query types.
"""
@enum HuntQueryType begin
    HUNT_IOC_SEARCH
    HUNT_PATTERN_MATCH
    HUNT_CORRELATION
    HUNT_ANOMALY
    HUNT_TIMELINE
    HUNT_ATTRIBUTION
    HUNT_TTP
    HUNT_CAMPAIGN
end

"""
    HuntQuery

Threat hunting query.
"""
struct HuntQuery
    id::UUID
    created_at::DateTime
    
    # Query definition
    name::String
    description::String
    query_type::HuntQueryType
    
    # Search criteria
    ioc_types::Vector{IOCType}
    categories::Vector{ThreatCategory}
    tags::Vector{String}
    sources::Vector{String}
    
    # Filters
    min_confidence::Float64
    min_risk_score::Float64
    date_from::Union{DateTime, Nothing}
    date_to::Union{DateTime, Nothing}
    
    # Pattern matching
    value_pattern::Union{Regex, Nothing}
    
    # Additional parameters
    params::Dict{String, Any}
end

"""
Create a hunt query.
"""
function create_hunt_query(;
                          name::String,
                          description::String="",
                          query_type::HuntQueryType=HUNT_IOC_SEARCH,
                          ioc_types::Vector{IOCType}=IOCType[],
                          categories::Vector{ThreatCategory}=ThreatCategory[],
                          tags::Vector{String}=String[],
                          sources::Vector{String}=String[],
                          min_confidence::Float64=0.0,
                          min_risk_score::Float64=0.0,
                          date_from::Union{DateTime, Nothing}=nothing,
                          date_to::Union{DateTime, Nothing}=nothing,
                          value_pattern::Union{Regex, String, Nothing}=nothing,
                          params::Dict{String, Any}=Dict{String, Any}())::HuntQuery
    
    pattern = if value_pattern isa String
        Regex(value_pattern, "i")
    else
        value_pattern
    end
    
    return HuntQuery(
        uuid4(), now(),
        name, description, query_type,
        ioc_types, categories, tags, sources,
        min_confidence, min_risk_score,
        date_from, date_to,
        pattern,
        params
    )
end

# ══════════════════════════════════════════════════════════════════════════════
# HUNT RESULT
# ══════════════════════════════════════════════════════════════════════════════

"""
    HuntResult

Result of a threat hunt.
"""
struct HuntResult
    query_id::UUID
    executed_at::DateTime
    duration_ms::Int64
    
    # Results
    matches::Vector{IOC}
    match_count::Int
    
    # Analysis
    correlations::Vector{CorrelationResult}
    clusters::Vector{ThreatCluster}
    anomalies::Vector{AnomalyResult}
    
    # Statistics
    type_distribution::Dict{IOCType, Int}
    category_distribution::Dict{ThreatCategory, Int}
    source_distribution::Dict{String, Int}
    risk_distribution::Dict{String, Int}
    
    # Recommendations
    recommendations::Vector{String}
end

# ══════════════════════════════════════════════════════════════════════════════
# HUNT EXECUTION
# ══════════════════════════════════════════════════════════════════════════════

"""
Execute a threat hunt.
"""
function execute_hunt(engine::VortexEngine, query::HuntQuery)::HuntResult
    start_time = time_ns()
    
    # Get all IOCs
    all_iocs = collect(values(engine.iocs))
    
    # Filter IOCs based on query criteria
    matches = IOC[]
    
    for ioc in all_iocs
        # Type filter
        if !isempty(query.ioc_types) && !(ioc.ioc_type in query.ioc_types)
            continue
        end
        
        # Confidence filter
        if ioc.confidence < query.min_confidence
            continue
        end
        
        # Risk score filter
        if ioc.risk_score < query.min_risk_score
            continue
        end
        
        # Date filters
        if query.date_from !== nothing && ioc.first_seen < query.date_from
            continue
        end
        if query.date_to !== nothing && ioc.first_seen > query.date_to
            continue
        end
        
        # Tag filter
        if !isempty(query.tags)
            has_tag = any(t -> lowercase(t) in lowercase.(ioc.tags), query.tags)
            if !has_tag
                continue
            end
        end
        
        # Source filter
        if !isempty(query.sources)
            if !(lowercase(ioc.source) in lowercase.(query.sources))
                continue
            end
        end
        
        # Pattern filter
        if query.value_pattern !== nothing
            if !occursin(query.value_pattern, ioc.value)
                continue
            end
        end
        
        push!(matches, ioc)
    end
    
    # Perform additional analysis based on query type
    correlations = CorrelationResult[]
    clusters = ThreatCluster[]
    anomalies = AnomalyResult[]
    
    if query.query_type == HUNT_CORRELATION && length(matches) > 1
        # Find correlations among matches
        correlations = correlate_iocs(matches[1:min(100, length(matches))])
    end
    
    if query.query_type == HUNT_ANOMALY && length(matches) > 5
        # Detect anomalies
        anomalies = anomaly_detection(matches)
    end
    
    # Calculate statistics
    type_dist = Dict{IOCType, Int}()
    category_dist = Dict{ThreatCategory, Int}()
    source_dist = Dict{String, Int}()
    risk_dist = Dict{String, Int}("critical" => 0, "high" => 0, 
                                  "medium" => 0, "low" => 0, "info" => 0)
    
    for ioc in matches
        type_dist[ioc.ioc_type] = get(type_dist, ioc.ioc_type, 0) + 1
        source_dist[ioc.source] = get(source_dist, ioc.source, 0) + 1
        
        category = classify_threat(ioc)
        category_dist[category] = get(category_dist, category, 0) + 1
        
        # Risk level
        risk_level = if ioc.risk_score >= 85
            "critical"
        elseif ioc.risk_score >= 65
            "high"
        elseif ioc.risk_score >= 40
            "medium"
        elseif ioc.risk_score >= 20
            "low"
        else
            "info"
        end
        risk_dist[risk_level] += 1
    end
    
    # Generate recommendations
    recommendations = generate_hunt_recommendations(matches, query)
    
    duration_ms = (time_ns() - start_time) ÷ 1_000_000
    
    return HuntResult(
        query.id, now(), duration_ms,
        matches, length(matches),
        correlations, clusters, anomalies,
        type_dist, category_dist, source_dist, risk_dist,
        recommendations
    )
end

"""
Generate recommendations based on hunt results.
"""
function generate_hunt_recommendations(matches::Vector{IOC}, 
                                      query::HuntQuery)::Vector{String}
    recommendations = String[]
    
    if isempty(matches)
        push!(recommendations, "No matches found. Consider broadening search criteria.")
        return recommendations
    end
    
    # High risk findings
    high_risk = filter(ioc -> ioc.risk_score >= 65, matches)
    if length(high_risk) > 0
        push!(recommendations, 
              "⚠️ $(length(high_risk)) high-risk IOCs found. Prioritize investigation.")
    end
    
    # Recent activity
    recent = filter(ioc -> (now() - ioc.last_seen) < Day(1), matches)
    if length(recent) > 0
        push!(recommendations,
              "🔴 $(length(recent)) IOCs seen in last 24 hours. Check for active threats.")
    end
    
    # Multiple sources confirmation
    multi_source = filter(ioc -> length(ioc.related_iocs) > 0, matches)
    if length(multi_source) > 0
        push!(recommendations,
              "✓ $(length(multi_source)) IOCs confirmed by multiple sources.")
    end
    
    # IP-based recommendations
    ip_iocs = filter(ioc -> ioc.ioc_type == IOC_IP, matches)
    if length(ip_iocs) > 10
        push!(recommendations,
              "📊 Large number of IP IOCs ($(length(ip_iocs))). Consider firewall rule generation.")
    end
    
    # Hash-based recommendations  
    hash_iocs = filter(ioc -> ioc.ioc_type in [IOC_HASH_MD5, IOC_HASH_SHA1, IOC_HASH_SHA256], matches)
    if length(hash_iocs) > 5
        push!(recommendations,
              "🔍 $(length(hash_iocs)) file hashes found. Export to EDR for hunting.")
    end
    
    # Domain recommendations
    domain_iocs = filter(ioc -> ioc.ioc_type == IOC_DOMAIN, matches)
    if length(domain_iocs) > 5
        push!(recommendations,
              "🌐 $(length(domain_iocs)) domains found. Consider DNS sinkholing.")
    end
    
    return recommendations
end

# ══════════════════════════════════════════════════════════════════════════════
# HUNT RULES
# ══════════════════════════════════════════════════════════════════════════════

"""
    HuntRule

Automated hunt rule that runs periodically.
"""
mutable struct HuntRule
    id::UUID
    created_at::DateTime
    
    # Rule definition
    name::String
    description::String
    enabled::Bool
    
    # Query
    query::HuntQuery
    
    # Schedule
    interval_minutes::Int
    last_run::Union{DateTime, Nothing}
    next_run::DateTime
    
    # Alerting
    alert_on_match::Bool
    min_matches_alert::Int
    alert_severity::ThreatSeverity
    
    # History
    run_count::Int
    total_matches::Int
end

"""
Create a hunt rule.
"""
function create_hunt_rule(;
                         name::String,
                         query::HuntQuery,
                         description::String="",
                         enabled::Bool=true,
                         interval_minutes::Int=60,
                         alert_on_match::Bool=true,
                         min_matches_alert::Int=1,
                         alert_severity::ThreatSeverity=SEVERITY_MEDIUM)::HuntRule
    
    return HuntRule(
        uuid4(), now(),
        name, description, enabled,
        query,
        interval_minutes, nothing, now() + Minute(interval_minutes),
        alert_on_match, min_matches_alert, alert_severity,
        0, 0
    )
end

# ══════════════════════════════════════════════════════════════════════════════
# PREDEFINED HUNTS
# ══════════════════════════════════════════════════════════════════════════════

"""
Hunt for high-risk C2 infrastructure.
"""
function hunt_c2_infrastructure()::HuntQuery
    return create_hunt_query(
        name="C2 Infrastructure",
        description="Hunt for command and control infrastructure",
        query_type=HUNT_IOC_SEARCH,
        ioc_types=[IOC_IP, IOC_DOMAIN, IOC_URL],
        tags=["c2", "command-and-control", "beacon", "callback"],
        min_risk_score=50.0
    )
end

"""
Hunt for active ransomware IOCs.
"""
function hunt_ransomware()::HuntQuery
    return create_hunt_query(
        name="Ransomware Hunt",
        description="Hunt for ransomware-related indicators",
        query_type=HUNT_IOC_SEARCH,
        tags=["ransomware", "ransom", "lockbit", "revil", "conti", "blackcat"],
        min_risk_score=60.0
    )
end

"""
Hunt for APT activity.
"""
function hunt_apt_activity()::HuntQuery
    return create_hunt_query(
        name="APT Activity",
        description="Hunt for advanced persistent threat indicators",
        query_type=HUNT_IOC_SEARCH,
        tags=["apt", "nation-state", "targeted", "espionage"],
        min_risk_score=70.0
    )
end

"""
Hunt for phishing infrastructure.
"""
function hunt_phishing()::HuntQuery
    return create_hunt_query(
        name="Phishing Infrastructure",
        description="Hunt for phishing-related indicators",
        query_type=HUNT_IOC_SEARCH,
        ioc_types=[IOC_URL, IOC_DOMAIN],
        tags=["phishing", "credential-theft", "fake", "impersonation"],
        min_risk_score=40.0
    )
end

"""
Hunt for cryptomining activity.
"""
function hunt_cryptomining()::HuntQuery
    return create_hunt_query(
        name="Cryptomining",
        description="Hunt for cryptomining-related indicators",
        query_type=HUNT_IOC_SEARCH,
        tags=["cryptominer", "mining", "coinhive", "monero"],
        min_risk_score=30.0
    )
end

"""
Hunt for recently active threats.
"""
function hunt_recent_threats(hours::Int=24)::HuntQuery
    return create_hunt_query(
        name="Recent Threats ($(hours)h)",
        description="Hunt for threats seen in the last $hours hours",
        query_type=HUNT_TIMELINE,
        date_from=now() - Hour(hours),
        min_risk_score=40.0
    )
end

"""
Hunt for anomalous IOCs.
"""
function hunt_anomalies()::HuntQuery
    return create_hunt_query(
        name="Anomaly Detection",
        description="Hunt for unusual or anomalous indicators",
        query_type=HUNT_ANOMALY,
        min_confidence=0.5,
        min_risk_score=30.0
    )
end

# ══════════════════════════════════════════════════════════════════════════════
# THREAT HUNTING INTERFACE
# ══════════════════════════════════════════════════════════════════════════════

"""
Quick threat hunt by value.
"""
function threat_hunt(engine::VortexEngine, value::String)::HuntResult
    query = create_hunt_query(
        name="Quick Hunt: $value",
        description="Quick search for: $value",
        query_type=HUNT_IOC_SEARCH,
        value_pattern=Regex(escape_string(value), "i")
    )
    return execute_hunt(engine, query)
end

"""
Threat hunt by IOC type.
"""
function threat_hunt_by_type(engine::VortexEngine, 
                            ioc_type::IOCType;
                            min_risk::Float64=0.0)::HuntResult
    query = create_hunt_query(
        name="Type Hunt: $ioc_type",
        description="Hunt for all $ioc_type indicators",
        query_type=HUNT_IOC_SEARCH,
        ioc_types=[ioc_type],
        min_risk_score=min_risk
    )
    return execute_hunt(engine, query)
end

"""
Threat hunt by category.
"""
function threat_hunt_by_category(engine::VortexEngine,
                                category::String;
                                min_risk::Float64=0.0)::HuntResult
    query = create_hunt_query(
        name="Category Hunt: $category",
        description="Hunt for $category related indicators",
        query_type=HUNT_IOC_SEARCH,
        tags=[category],
        min_risk_score=min_risk
    )
    return execute_hunt(engine, query)
end

"""
Export hunt results to Markdown report.
"""
function export_hunt_report(result::HuntResult; detailed::Bool=false)::String
    io = IOBuffer()
    
    println(io, "# Threat Hunt Report")
    println(io, "")
    println(io, "**Executed:** $(result.executed_at)")
    println(io, "**Duration:** $(result.duration_ms) ms")
    println(io, "**Matches:** $(result.match_count)")
    println(io, "")
    
    # Risk distribution
    println(io, "## Risk Distribution")
    println(io, "")
    println(io, "| Level | Count |")
    println(io, "|-------|-------|")
    for level in ["critical", "high", "medium", "low", "info"]
        count = get(result.risk_distribution, level, 0)
        println(io, "| $level | $count |")
    end
    println(io, "")
    
    # Type distribution
    if !isempty(result.type_distribution)
        println(io, "## IOC Type Distribution")
        println(io, "")
        for (t, count) in sort(collect(result.type_distribution), by=x -> x[2], rev=true)
            println(io, "- **$t:** $count")
        end
        println(io, "")
    end
    
    # Recommendations
    if !isempty(result.recommendations)
        println(io, "## Recommendations")
        println(io, "")
        for rec in result.recommendations
            println(io, "- $rec")
        end
        println(io, "")
    end
    
    # Detailed matches
    if detailed && !isempty(result.matches)
        println(io, "## Matches")
        println(io, "")
        for ioc in result.matches[1:min(50, length(result.matches))]
            println(io, "### $(ioc.value)")
            println(io, "- Type: $(ioc.ioc_type)")
            println(io, "- Risk: $(ioc.risk_score)")
            println(io, "- Confidence: $(ioc.confidence)")
            println(io, "- Source: $(ioc.source)")
            if !isempty(ioc.tags)
                println(io, "- Tags: $(join(ioc.tags, ", "))")
            end
            println(io, "")
        end
    end
    
    return String(take!(io))
end
